//go:build !no_xray

package core

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"

	"github.com/glitch-vpn/libglitchcore/internal/liveness"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
)

// routedHandler is an outbound handler that does nothing with its flow.
type routedHandler struct {
	outbound.Handler
	tag string
}

func (h routedHandler) Tag() string                             { return h.tag }
func (routedHandler) Dispatch(context.Context, *transport.Link) {}

// routedHandlers is the instance's outbound manager of a test: every tag has a
// handler.
type routedHandlers struct {
	outbound.Manager
}

func (routedHandlers) GetHandler(tag string) outbound.Handler { return routedHandler{tag: tag} }
func (routedHandlers) GetDefaultHandler() outbound.Handler    { return routedHandler{tag: "proxy"} }

// routingDispatcher is a dispatcher whose flows end at the handler of a tag a
// test names, once routed is closed, and that echoes what it is sent. A nil
// routed routes at once.
type routingDispatcher struct {
	handlers outbound.Manager
	tag      string
	routed   chan struct{}
}

func (routingDispatcher) Type() interface{} { return nil }
func (routingDispatcher) Start() error      { return nil }
func (routingDispatcher) Close() error      { return nil }

func (d routingDispatcher) route(ctx context.Context, link *transport.Link) {
	if d.routed != nil {
		<-d.routed
	}
	d.handlers.GetHandler(d.tag).Dispatch(ctx, link)
}

func (d routingDispatcher) Dispatch(ctx context.Context, _ xrayNet.Destination) (*transport.Link, error) {
	fromExit, toUser := pipe.New(pipe.WithoutSizeLimit())
	go func() {
		d.route(ctx, &transport.Link{})
		answer := buf.New()
		_, _ = answer.WriteString("answer")
		_ = toUser.WriteMultiBuffer(buf.MultiBuffer{answer})
	}()
	return &transport.Link{Reader: fromExit, Writer: discardWriter{}}, nil
}

func (d routingDispatcher) DispatchLink(ctx context.Context, _ xrayNet.Destination, link *transport.Link) error {
	mb, err := link.Reader.ReadMultiBuffer()
	buf.ReleaseMulti(mb)
	if err != nil {
		return err
	}
	d.route(ctx, link)
	answer := buf.New()
	_, _ = answer.WriteString("answer")
	return link.Writer.WriteMultiBuffer(buf.MultiBuffer{answer})
}

type discardWriter struct{}

func (discardWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	return nil
}

func userFlowContext(tag string) context.Context {
	return session.ContextWithInbound(context.Background(), &session.Inbound{Tag: tag})
}

func readAll(t *testing.T, r buf.Reader) {
	t.Helper()
	mb, err := r.ReadMultiBuffer()
	if err != nil {
		t.Fatal(err)
	}
	buf.ReleaseMulti(mb)
}

func countingDispatcherOn(traffic *xrayUserTraffic, tag string, routed chan struct{}) *xrayCountingDispatcher {
	handlers := &xrayExitManager{Manager: routedHandlers{}, exit: traffic.exit}
	return &xrayCountingDispatcher{Dispatcher: routingDispatcher{handlers: handlers, tag: tag, routed: routed}, traffic: traffic}
}

func eventually(t *testing.T, ok func() bool, describe func() string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal(describe())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Only a flow the main exit carries counts, in both directions: what it sent and
// what the exit sent back. A flow routed direct, to a block rule or to another
// named server is not the main exit's, and a probe is the core's own.
func TestXrayCountingDispatcher_CountsOnlyTheFlowsTheMainExitCarries(t *testing.T) {
	destination := xrayNet.TCPDestination(xrayNet.ParseAddress("203.0.113.5"), 443)
	cases := []struct {
		name         string
		inbound, tag string
		wantRx       uint64
		wantTx       uint64
	}{
		{"main exit", "app", "proxy", 6, 5},
		{"another named server", "app", "server-b", 0, 0},
		{"direct", "app", "direct", 0, 0},
		{"block", "app", "block", 0, 0},
		{"the core's own probe", xrayconfig.ExitEchoTag, "proxy", 0, 0},
	}
	for _, c := range cases {
		describe := func(traffic *xrayUserTraffic) func() string {
			return func() string {
				rx, tx := traffic.read()
				return fmt.Sprintf("rx, tx = %d, %d, want %d, %d", rx, tx, c.wantRx, c.wantTx)
			}
		}
		t.Run(c.name+"/Dispatch", func(t *testing.T) {
			traffic := newXrayUserTraffic([]string{"proxy"})
			d := countingDispatcherOn(traffic, c.tag, nil)
			link, err := d.Dispatch(userFlowContext(c.inbound), destination)
			if err != nil {
				t.Fatal(err)
			}
			sent := buf.New()
			_, _ = sent.WriteString("hello")
			_ = link.Writer.WriteMultiBuffer(buf.MultiBuffer{sent})
			readAll(t, link.Reader)
			eventually(t, func() bool { rx, tx := traffic.read(); return rx == c.wantRx && tx == c.wantTx }, describe(traffic))
		})
		t.Run(c.name+"/DispatchLink", func(t *testing.T) {
			traffic := newXrayUserTraffic([]string{"proxy"})
			d := countingDispatcherOn(traffic, c.tag, nil)
			fromUser, toDispatcher := pipe.New(pipe.WithoutSizeLimit())
			fromDispatcher, toUser := pipe.New(pipe.WithoutSizeLimit())
			sent := buf.New()
			_, _ = sent.WriteString("hello")
			_ = toDispatcher.WriteMultiBuffer(buf.MultiBuffer{sent})
			if err := d.DispatchLink(userFlowContext(c.inbound), destination, &transport.Link{Reader: fromUser, Writer: toUser}); err != nil {
				t.Fatal(err)
			}
			readAll(t, fromDispatcher)
			eventually(t, func() bool { rx, tx := traffic.read(); return rx == c.wantRx && tx == c.wantTx }, describe(traffic))
		})
	}
}

// What a flow sends before its route is chosen is the exit's send once the
// route reaches the exit, and nobody's when it goes elsewhere.
func TestXrayCountingDispatcher_CountsWhatWasSentBeforeTheRouteWasKnown(t *testing.T) {
	destination := xrayNet.TCPDestination(xrayNet.ParseAddress("203.0.113.5"), 443)
	for _, c := range []struct {
		tag    string
		wantTx uint64
	}{{"proxy", 5}, {"direct", 0}} {
		t.Run(c.tag, func(t *testing.T) {
			traffic := newXrayUserTraffic([]string{"proxy"})
			routed := make(chan struct{})
			d := countingDispatcherOn(traffic, c.tag, routed)
			link, err := d.Dispatch(userFlowContext("app"), destination)
			if err != nil {
				t.Fatal(err)
			}
			send := func() {
				sent := buf.New()
				_, _ = sent.WriteString("hello")
				_ = link.Writer.WriteMultiBuffer(buf.MultiBuffer{sent})
			}
			send()
			if _, tx := traffic.read(); tx != 0 {
				t.Fatalf("tx = %d before the route is known, want 0", tx)
			}
			close(routed)
			eventually(t, func() bool { _, tx := traffic.read(); return tx == c.wantTx }, func() string {
				_, tx := traffic.read()
				return fmt.Sprintf("tx = %d once routed, want %d", tx, c.wantTx)
			})
			send()
			if _, tx := traffic.read(); tx != 2*c.wantTx {
				t.Fatalf("tx = %d after a second send, want %d", tx, 2*c.wantTx)
			}
		})
	}
}

// Only a flow of the main exit shows that its server carries.
func TestXrayUserTraffic_ALargeFlowOfTheMainExitClearsItsServer(t *testing.T) {
	traffic := newXrayUserTraffic(nil)
	traffic.cut = new(serverCut)
	flow := &xrayUserFlow{traffic: traffic}
	flow.received(carriedFlowBytes)
	if traffic.cut.epoch.Load() != 0 {
		t.Fatal("a flow that did not reach the main exit cleared it")
	}
	flow.reachedExit()
	if flow.received(carriedFlowBytes); traffic.cut.epoch.Load() != 1 {
		t.Fatal("the main exit's large flow did not clear it")
	}
}

// answeringExit is a SOCKS5 server on loopback standing for an exit. It answers
// every CONNECT with success and, in blackhole mode, relays nothing, or relays
// to the destination and refuses when that fails. With trickleEvery set it
// relays only to relayedPort, counting the connections made, and sends a byte
// every trickleEvery to a flow to anywhere else, as a user's flow is answered.
type answeringExit struct {
	blackhole    bool
	trickleEvery time.Duration
	relayedPort  int
	relayed      atomic.Int64
}

func (e *answeringExit) start(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			go e.serve(client)
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

func (e *answeringExit) serve(client net.Conn) {
	defer client.Close()
	head := make([]byte, 262)
	if _, err := io.ReadFull(client, head[:2]); err != nil {
		return
	}
	_, _ = io.ReadFull(client, head[:head[1]])
	_, _ = client.Write([]byte{5, 0})
	if _, err := io.ReadFull(client, head[:4]); err != nil {
		return
	}
	var host string
	switch head[3] {
	case 1:
		_, _ = io.ReadFull(client, head[:4])
		host = net.IP(head[:4]).String()
	case 3:
		_, _ = io.ReadFull(client, head[:1])
		length := int(head[0])
		_, _ = io.ReadFull(client, head[:length])
		host = string(head[:length])
	default:
		return
	}
	_, _ = io.ReadFull(client, head[:2])
	port := binary.BigEndian.Uint16(head[:2])
	if e.blackhole {
		_, _ = client.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		_, _ = io.Copy(io.Discard, client)
		return
	}
	if e.trickleEvery > 0 && int(port) != e.relayedPort {
		_, _ = client.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		go func() { _, _ = io.Copy(io.Discard, client) }()
		for {
			time.Sleep(e.trickleEvery)
			if _, err := client.Write([]byte{'.'}); err != nil {
				return
			}
		}
	}
	if e.trickleEvery > 0 {
		e.relayed.Add(1)
	}
	upstream, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))), 5*time.Second)
	if err != nil {
		_, _ = client.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()
	_, _ = client.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, client); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, upstream); done <- struct{}{} }()
	<-done
}

func startXrayOnExit(t *testing.T, exitPort int, opts map[string]string) (*CoreController, string) {
	t.Helper()
	x := newXraySessionController(t)
	request, addr := xrayProxyStart(t)
	request.Config = "socks://127.0.0.1:" + strconv.Itoa(exitPort) + "#exit"
	delete(request.Opts, "livenessSec")
	for key, value := range opts {
		request.Opts[key] = value
	}
	if result := x.HandleXrayStart(request); result != glitchCoreResultSuccess {
		t.Fatalf("xray start = %d", result)
	}
	waitFor(t, "xray", func() bool { return x.current.Load() != nil })
	return x, addr
}

func closedLoopbackPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	return port
}

var fastLivenessOpts = map[string]string{
	"livenessIntervalSec": "10", "livenessProbeTimeoutSec": "2", "livenessQuickIntervalSec": "1",
	"livenessSilenceSec": "1", "livenessStallSec": "1",
}

// A SOCKS exit answers every CONNECT, so xray's own bytes with the server come
// back for a probe that reaches nothing. Those are not the link carrying data:
// the link reads down.
func TestXrayLiveness_AnExitThatAnswersButReachesNothingReadsDown(t *testing.T) {
	for name, exit := range map[string]struct {
		*answeringExit
		probeURL string
	}{
		"upstream refuses":     {&answeringExit{}, "http://127.0.0.1:" + strconv.Itoa(closedLoopbackPort(t)) + "/generate_204"},
		"upstream black holed": {&answeringExit{blackhole: true}, "http://203.0.113.1/generate_204"},
	} {
		t.Run(name, func(t *testing.T) {
			opts := map[string]string{"probeUrl": exit.probeURL}
			for key, value := range fastLivenessOpts {
				opts[key] = value
			}
			x, _ := startXrayOnExit(t, exit.start(t), opts)
			deadline := time.Now().Add(30 * time.Second)
			for !linkIs(x.current.Load(), liveness.StateDown) {
				if time.Now().After(deadline) {
					t.Fatalf("link still %v after 30 s of probes that reach nothing", liveness.State(x.current.Load().linkState.Load()))
				}
				time.Sleep(100 * time.Millisecond)
			}
		})
	}
}

// The probe's connection to the exit, closed as TLS closes it, moves xray's
// own outbound counters, and none of the user's.
func TestXrayLiveness_ProbeTrafficIsNeitherProofNorSilence(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()
	exitPort := (&answeringExit{}).start(t)
	x, proxyAddr := startXrayOnExit(t, exitPort, map[string]string{"livenessIntervalSec": "300"})
	address := server.Listener.Addr().String()

	probe := func() {
		dial := xrayRunOf(x).dial(xrayconfig.ExitEchoTag)
		conn, err := dial(context.Background(), "tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Transport: &http.Transport{
			DialContext:       func(context.Context, string, string) (net.Conn, error) { return conn, nil },
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
		}}
		response, err := client.Get("https://" + address)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		client.CloseIdleConnections()
		_ = conn.Close()
	}
	// The exit is probed on start; let that settle.
	time.Sleep(time.Second)
	rxBefore, txBefore := xrayRunOf(x).users.read()
	outboundRxBefore, outboundTxBefore := xrayRunOf(x).traffic()
	for range 3 {
		probe()
	}
	time.Sleep(time.Second)
	rx, tx := xrayRunOf(x).users.read()
	outboundRx, outboundTx := xrayRunOf(x).traffic()
	if outboundRx == outboundRxBefore || outboundTx == outboundTxBefore {
		t.Fatalf("the probes moved xray's outbound counters by %d down, %d up: the test would not tell", outboundRx-outboundRxBefore, outboundTx-outboundTxBefore)
	}
	if rx != rxBefore || tx != txBefore {
		t.Fatalf("three probes moved the user's traffic by %d down, %d up", rx-rxBefore, tx-txBefore)
	}

	// The user's own flow through the proxy inbound does.
	transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: proxyAddr}), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}
	response, err := (&http.Client{Transport: transport}).Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	time.Sleep(200 * time.Millisecond)
	if userRx, userTx := xrayRunOf(x).users.read(); userRx <= rx || userTx <= tx {
		t.Fatalf("a user's request through the exit moved the user's traffic to %d down, %d up from %d, %d", userRx, userTx, rx, tx)
	}
}
