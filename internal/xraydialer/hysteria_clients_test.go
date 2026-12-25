//go:build !no_xray

package xraydialer

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"net"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/miekg/dns"
	xrayNet "github.com/xtls/xray-core/common/net"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/instance"
)

// startHysteriaECHServer finishes QUIC handshakes with the key and certificate
// of an echServer, and counts the datagrams that reach it.
func startHysteriaECHServer(t *testing.T) (server *echServer, link string, datagrams *atomic.Int64) {
	t.Helper()
	server = startECHServer(t)
	config := server.config.Clone()
	config.NextProtos = []string{"h3"}
	// A rejected hello never reaches Accept: the client does not trust the
	// outer certificate. Record the name the server saw before it answered.
	config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if hello.ServerName == "outer.test" {
			server.hellos <- echHello{name: hello.ServerName}
		}
		return nil, nil
	}
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	datagrams = new(atomic.Int64)
	transport := &quic.Transport{Conn: countedPackets{socket, datagrams}}
	listener, err := transport.Listen(config, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = transport.Close(); _ = socket.Close() })
	go func() {
		for {
			conn, err := listener.Accept(t.Context())
			if err != nil {
				return
			}
			state := conn.ConnectionState().TLS
			server.hellos <- echHello{accepted: state.ECHAccepted, name: state.ServerName}
			_ = conn.CloseWithError(0, "")
		}
	}()
	return server, "hy2://pw@" + socket.LocalAddr().String() + "?sni=inner.test&pinSHA256=" + server.pin, datagrams
}

type countedPackets struct {
	net.PacketConn
	read *atomic.Int64
}

func (c countedPackets) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil {
		c.read.Add(1)
	}
	return n, addr, err
}

func TestHysteriaLookupDoesNotBlockOtherServers(t *testing.T) {
	silent, accepted := silentResolver(t)
	server, link, _ := startHysteriaECHServer(t)
	waiting := sendThroughProbe(t, link+"&ech="+url.QueryEscape("front.test+"+silent), "")
	select {
	case c := <-accepted:
		defer c.Close()
	case <-time.After(3 * time.Second):
		t.Fatal("no ECH lookup")
	}
	start := time.Now()
	list := base64.StdEncoding.EncodeToString(server.rotate(t))
	closeOther := sendThroughProbe(t, link+"&ech="+url.QueryEscape(list), "")
	server.requireAccepted(t)
	closeOther()
	waiting()
	if time.Since(start) > 2*time.Second {
		t.Error("another client waited for the silent resolver")
	}
}

// The controller runs one session at a time. Use the independent instance
// constructor so two sets of session sockets can overlap.
func hysteriaSession(t *testing.T, link string) (*xrayCore.Instance, *InstanceSockets, func()) {
	t.Helper()
	res, err := xrayconfig.BuildConfigResolvingAtDial(link)
	if err != nil {
		t.Fatal(err)
	}
	built, err := xrayconfig.BuildCoreConfig(res.Config, res.OutboundTags, "")
	if err != nil {
		t.Fatal(err)
	}
	instance.StripLogApp(built)
	sockets, err := BindSessionSockets(built, res, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	inst, err := instance.NewProbe(built, nil)
	if err != nil {
		sockets.Close()
		t.Fatal(err)
	}
	sockets.SetSession(inst)
	stop := sync.OnceFunc(func() {
		sockets.Close()
		_ = Close(inst)
		sockets.WaitForHops()
	})
	t.Cleanup(stop)
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	return inst, sockets, stop
}

func TestHysteriaAsksForItsECHKeyAgain(t *testing.T) {
	server, link, datagrams := startHysteriaECHServer(t)
	records := &echRecords{}
	link += "&ech=" + url.QueryEscape("front.test+"+records.serveUDP(t))
	inst, sockets, _ := hysteriaSession(t, link)
	flow := func() {
		t.Helper()
		conn, err := DialTCP(t.Context(), inst, "", "flow.test:443")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("hello"))
		_ = conn.SetReadDeadline(time.Now().Add(6 * time.Second))
		_, _ = conn.Read(make([]byte, 1))
	}

	flow()
	flow()
	if n := datagrams.Load(); n != 0 {
		t.Fatalf("%d datagrams were sent without the key", n)
	}
	if asked := records.questions(); len(asked) == 0 || !slices.Equal(asked[:1], frontQuestion) {
		t.Fatal("the link's DNS server was not asked")
	}

	records.publish(server.rotate(t), 1)
	flow()
	server.requireAccepted(t)
	records.publish(server.rotate(t), 300)
	time.Sleep(1100 * time.Millisecond)
	// The old list may serve once, while the new one is asked for.
	flow()
	for tries := 0; ; tries++ {
		hello := server.next(t)
		if hello.accepted {
			break
		}
		if tries >= 2 {
			t.Fatal("still using an expired ECH key")
		}
		if hello.name == "inner.test" {
			t.Fatal("the name was sent in the clear")
		}
		flow()
	}
	records.questions()
	flow()
	server.requireAccepted(t)
	if asked := records.questions(); len(asked) != 0 {
		t.Errorf("asked for a key that still holds: %v", asked)
	}

	// All the flows after a reset need the replacement key, even those
	// already waiting for the old client's lock when it is retired.
	records.publish(server.rotate(t), 300)
	sockets.Reset()
	for range 8 {
		defer startTestDispatch(t, t.Context(), inst, "tcp:flow.test:443", "hello")()
	}
	for range 8 {
		server.requireAccepted(t)
	}
	if !slices.Equal(records.questions(), frontQuestion) {
		t.Error("expected one lookup after reset")
	}
}

// Xray builds a client once with the answer it reads here. A cut one would leave
// the client with a junk list for as long as the session runs.
func TestResetLeavesTheListOfAKeptClient(t *testing.T) {
	s := newInstanceSockets()
	defer s.Close()
	question := newECHQuestion("udp://127.0.0.1:1", "front.test")
	s.echLists[question] = &echList{list: []byte("list"), until: time.Now().Add(time.Minute)}
	conn := (&managedSystemDialer{}).answerECHLookup(instanceSocketDial{sockets: s, echServer: question.server, keepsClient: true}, nil)
	defer conn.Close()
	s.Reset()
	query, err := new(dns.Msg).SetQuestion(question.name, dns.TypeHTTPS).Pack()
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(query); err != nil {
		t.Fatal(err)
	}
	wire := make([]byte, dns.MinMsgSize)
	n, err := conn.Read(wire)
	reply := new(dns.Msg)
	if err != nil || reply.Unpack(wire[:n]) != nil || len(reply.Answer) != 1 {
		t.Fatalf("the answer was cut: %v", err)
	}
}

func TestHysteriaClientsAreXrays(t *testing.T) {
	server, link, _ := startHysteriaECHServer(t)
	waitForHysteriaClients(t, 0) // those of the tests before
	flow := func(inst *xrayCore.Instance) {
		defer startTestDispatch(t, t.Context(), inst, "tcp:flow.test:443", "hello")()
		server.next(t)
	}
	first, _, stopFirst := hysteriaSession(t, link)
	second, _, stopSecond := hysteriaSession(t, link)
	flow(first)
	flow(second)
	waitForHysteriaClients(t, 2)
	stopFirst()
	waitForHysteriaClients(t, 1)
	flow(second)
	stopSecond()
	waitForHysteriaClients(t, 0)
}

// Xray makes the manager on its first dial.
var hysteriaDialed atomic.Bool

func init() {
	dial := transportDialers[hysteriaTransport]
	transportDialers[hysteriaTransport] = func(ctx context.Context, dest xrayNet.Destination, stream *internet.MemoryStreamConfig) (stat.Connection, error) {
		defer hysteriaDialed.Store(true)
		return dial(ctx, dest, stream)
	}
}

// countHysteriaClients is for when no dial runs beside.
func countHysteriaClients() int {
	if !hysteriaDialed.Load() || hysteriaClients == nil {
		return 0
	}
	hysteriaClients.RLock()
	defer hysteriaClients.RUnlock()
	return len(hysteriaClients.m)
}

func waitForHysteriaClients(t *testing.T, want int) {
	t.Helper()
	for deadline := time.Now().Add(6 * time.Second); countHysteriaClients() != want; {
		if time.Now().After(deadline) {
			t.Fatalf("xray holds %d Hysteria clients, want %d", countHysteriaClients(), want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
