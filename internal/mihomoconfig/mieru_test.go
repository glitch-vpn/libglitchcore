//go:build !no_mihomo

package mihomoconfig

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/enfein/mieru/v3/apis/constant"
	"github.com/enfein/mieru/v3/apis/model"
	"github.com/enfein/mieru/v3/apis/server"
	pb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	"google.golang.org/protobuf/proto"

	"github.com/glitch-vpn/libglitchcore/internal/loopbackport"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

const standardMieru = "mieru://CigKBW90aGVyEgsKBWFsaWNlEgJwdxoSCgoxOTIuMC4yLjEwGgQIUBACCikKB2V4YW1wbGUSCwoFYWxpY2USAnB3GhEKCTE5Mi4wLjIuMRoECDUQAhIHZXhhbXBsZSAF"
const simpleMieru = "mierus://alice:pw@192.0.2.1?profile=example&port=20000-20010&port=443&protocol=TCP&protocol=UDP"

func TestMieruLinks(t *testing.T) {
	links := []string{standardMieru, simpleMieru + "&multiplexing=MULTIPLEXING_HIGH&handshake-mode=HANDSHAKE_STANDARD#Example"}
	for _, link := range links {
		if later, err := CheckLink(link, ""); err != nil || !later {
			t.Errorf("check: %v", err)
		}
	}
	raw, _, err := buildRaw(links, Inbound{MixedPort: 7890}, Options{}, routing.Profile{})
	if err != nil {
		t.Fatal(err)
	}
	if len(raw.Proxy) != 2 || len(raw.ProxyGroup) != 1 {
		t.Fatal("want one proxy per server and only the pool group")
	}
	p := proxyNamed(t, raw.Proxy, "proxy-0")
	if p["port"] != 53 || p["server"] != "192.0.2.1" || p["transport"] != "TCP" {
		t.Error("wrong active profile")
	}
	p = proxyNamed(t, raw.Proxy, "Example")
	if p["port-range"] != "20000-20010" || p["port"] != nil || p["transport"] != "TCP" || p["multiplexing"] != "MULTIPLEXING_HIGH" || p["handshake-mode"] != "HANDSHAKE_STANDARD" {
		t.Error("lost the first binding or the options")
	}
	cfg, err := ParseRawConfig(raw, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"proxy-0", "Example"} {
		if _, ok := cfg.Proxies[name].Adapter().(*mieruAdapter); !ok {
			t.Errorf("the session dials %s past mieruAdapter", name)
		}
	}
}

func TestMieruPortRangeLimit(t *testing.T) {
	const document = `{"type":"mieru","server":"127.0.0.1","username":"user","password":"pw","transport":"TCP","port-range":"%s"}`
	for ports, carried := range map[string]bool{"20000-30000": true, "1-16384": true, "1-16385": false, "1-65535": false} {
		if _, err := CheckLink(stored(fmt.Sprintf(document, ports)), ""); (err == nil) != carried {
			t.Errorf("document with ports %s: %v", ports, err)
		}
		if _, err := CheckLink(strings.Replace(simpleMieru, "20000-20010", ports, 1), ""); (err == nil) != carried {
			t.Errorf("link with ports %s: %v", ports, err)
		}
	}
}

func TestMieruInvalid(t *testing.T) {
	for _, link := range []string{
		"mieru://SECRET",
		simpleMieru + "&port=3",
		strings.Replace(simpleMieru, "TCP", "SECRET", 1),
		strings.Replace(simpleMieru, "20010", "65536", 1),
		simpleMieru + "&traffic-pattern=SECRET",
		"mieru://CkQKA09uZRILCgVhbGljZRICcHcaFxIPb25lLmV4YW1wbGUuY29tGgQINRACGhcSD3R3by5leGFtcGxlLmNvbRoECDUQAhIDT25lIAU=",
	} {
		_, err := CheckLink(link, "")
		if err == nil || strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "alice") {
			t.Error("expected a private refusal")
		}
	}
}

// deadTarget is a port mieruServer never answers for, as its own server does
// for a target it cannot reach.
const deadTarget = 7

// bannerTarget speaks first, as a mail server does.
const bannerTarget = 25

type mieruServer struct {
	port     int
	requests atomic.Int64
}

func startMieruServer(t *testing.T, transport pb.TransportProtocol) *mieruServer {
	t.Helper()
	port, err := loopbackport.Pick()
	if err != nil {
		t.Fatal(err)
	}
	m := &mieruServer{port: port}
	s := server.NewServer()
	if err := s.Store(&server.ServerConfig{Config: &pb.ServerConfig{
		PortBindings: []*pb.PortBinding{{Port: proto.Int32(int32(m.port)), Protocol: transport.Enum()}},
		Users:        []*pb.User{{Name: proto.String("alice"), Password: proto.String("pw")}},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { go func() { _ = s.Stop() }() })
	go func() {
		for s.IsRunning() {
			conn, request, err := s.Accept()
			if err != nil {
				continue
			}
			m.requests.Add(1)
			if request.DstAddr.Port == deadTarget {
				continue
			}
			go func() {
				defer conn.Close()
				reply := &model.Response{Reply: constant.Socks5ReplySuccess, BindAddr: model.AddrSpec{IP: net.IPv4zero}}
				if reply.WriteToSocks5(conn) == nil {
					if request.DstAddr.Port == bannerTarget {
						_, _ = io.WriteString(conn, "220 ")
					}
					_, _ = io.Copy(conn, conn)
				}
			}()
		}
	}()
	return m
}

func openMieru(t *testing.T, port int, transport string) C.Proxy {
	t.Helper()
	proxy, err := OpenProxy(fmt.Sprintf("mierus://alice:pw@127.0.0.1?profile=test&multiplexing=MULTIPLEXING_HIGH&port=%d&protocol=%s", port, transport), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close() })
	return proxy
}

func dialWithin(proxy C.Proxy, limit time.Duration, port uint16) (C.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	return proxy.DialContext(ctx, &C.Metadata{NetWork: C.TCP, Host: "target.test", DstPort: port})
}

func echoes(conn net.Conn) bool {
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		return false
	}
	_, err := io.ReadFull(conn, make([]byte, 4))
	return err == nil
}

func openEchoes(t *testing.T, proxy C.Proxy, count int) []C.Conn {
	t.Helper()
	var flows []C.Conn
	for range count {
		conn, err := dialWithin(proxy, 5*time.Second, 80)
		if err != nil || !echoes(conn) {
			t.Fatalf("a flow to a live server: %v", err)
		}
		flows = append(flows, conn)
	}
	return flows
}

func eachMieruTransport(t *testing.T, test func(*testing.T, pb.TransportProtocol)) {
	for _, transport := range []pb.TransportProtocol{pb.TransportProtocol_TCP, pb.TransportProtocol_UDP} {
		t.Run(transport.String(), func(t *testing.T) { test(t, transport) })
	}
}

// The client carries many flows over one socket.
func TestMieru_AServerThatSpeaksFirst(t *testing.T) {
	eachMieruTransport(t, func(t *testing.T, transport pb.TransportProtocol) {
		port := startMieruServer(t, transport).port
		for _, mode := range []string{"HANDSHAKE_STANDARD", "HANDSHAKE_NO_WAIT"} {
			proxy := openMieru(t, port, transport.String()+"&handshake-mode="+mode)
			conn, err := dialWithin(proxy, 5*time.Second, bannerTarget)
			if err != nil {
				t.Fatal(err)
			}
			// mihomo's tunnel does so before it reads.
			if N.NeedHandshake(conn) {
				_, _ = conn.Write(nil)
			}
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.ReadFull(conn, make([]byte, 4)); err != nil {
				t.Errorf("%s: no banner came: %v", mode, err)
			}
			_ = conn.Close()
		}
	})
}

func TestMieru_ADialThatFailsLeavesTheOtherFlows(t *testing.T) {
	eachMieruTransport(t, func(t *testing.T, transport pb.TransportProtocol) {
		peer := startMieruServer(t, transport)
		proxy := openMieru(t, peer.port, transport.String())
		dead := make(chan error, 1)
		go func() {
			_, err := dialWithin(proxy, time.Second, deadTarget)
			dead <- err
		}()
		for peer.requests.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		flows := openEchoes(t, proxy, 20)
		if err := <-dead; !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("dial to a dead target: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
		for _, flow := range flows {
			if !echoes(flow) {
				t.Fatal("the failed dial ended a live flow")
			}
		}
		if got := peer.requests.Load(); got != 21 {
			t.Errorf("21 dials made %d requests", got)
		}
	})
}

func TestMieru_CloseIsPromptAndFinal(t *testing.T) {
	eachMieruTransport(t, func(t *testing.T, transport pb.TransportProtocol) {
		peer := startMieruServer(t, transport)
		proxy := openMieru(t, peer.port, transport.String())
		flows := openEchoes(t, proxy, 20)
		sockets := proxy.Adapter().(*mieruAdapter).sockets
		sockets.mu.Lock()
		var addresses []net.Addr
		for socket := range sockets.open {
			addresses = append(addresses, socket.(interface{ LocalAddr() net.Addr }).LocalAddr())
		}
		sockets.mu.Unlock()
		pending := make(chan error, 1)
		go func() {
			_, err := dialWithin(proxy, 8*time.Second, deadTarget)
			pending <- err
		}()
		for peer.requests.Load() < 21 {
			time.Sleep(time.Millisecond)
		}

		started := time.Now()
		_ = proxy.Close()
		for _, flow := range flows {
			_ = flow.Close()
		}
		if err := <-pending; !errors.Is(err, net.ErrClosed) {
			t.Errorf("a dial under way: %v", err)
		}
		if took := time.Since(started); took > 500*time.Millisecond {
			t.Errorf("closing 20 flows took %v", took)
		}
		if len(addresses) == 0 {
			t.Error("the client's sockets are not held")
		}
		for _, address := range addresses {
			if transport == pb.TransportProtocol_UDP {
				again, err := net.ListenPacket("udp4", address.String())
				if err != nil {
					t.Fatal("a socket is open after the close")
				}
				_ = again.Close()
			}
		}
		before := peer.requests.Load()
		if _, err := dialWithin(proxy, time.Second, 80); !errors.Is(err, net.ErrClosed) {
			t.Errorf("a dial after the close: %v", err)
		}
		if peer.requests.Load() != before {
			t.Error("a closed server was dialed")
		}
	})
}

type countingAdapter struct {
	C.ProxyAdapter
	dials atomic.Int32
}

func (a *countingAdapter) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	a.dials.Add(1)
	return nil, errors.ErrUnsupported
}

func (a *countingAdapter) Close() error { return nil }

// A dial would start the client again, and nothing would close it.
func TestMieru_AClosedAdapterLeavesTheClientAlone(t *testing.T) {
	native := &countingAdapter{}
	m := &mieruAdapter{ProxyAdapter: native, sockets: &mieruSockets{open: map[io.Closer]struct{}{}}}
	m.life, m.end = context.WithCancel(context.Background())
	_ = m.Close()
	if _, err := m.DialContext(t.Context(), &C.Metadata{}); !errors.Is(err, net.ErrClosed) {
		t.Errorf("dial: %v", err)
	}
	time.Sleep(20 * time.Millisecond)
	if native.dials.Load() != 0 {
		t.Error("the client was dialed")
	}
}

func TestMieru_SilentServer(t *testing.T) {
	peer, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	proxy := openMieru(t, peer.Addr().(*net.TCPAddr).Port, "TCP")
	started := time.Now()
	if _, err := dialWithin(proxy, 300*time.Millisecond, 80); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("dial: %v", err)
	}
	if took := time.Since(started); took > time.Second {
		t.Errorf("a dial of 300 ms took %v", took)
	}
	conn, err := peer.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = proxy.Close()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	var timeout net.Error
	if _, err := io.Copy(io.Discard, conn); errors.As(err, &timeout) && timeout.Timeout() {
		t.Error("the connection is open after the close")
	}
}

type pipeDialer struct{ far net.Conn }

func (d *pipeDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	near, far := net.Pipe()
	d.far = far
	return near, nil
}

func (d *pipeDialer) ListenPacket(context.Context, string, string, netip.AddrPort) (net.PacketConn, error) {
	return nil, errors.ErrUnsupported
}

func TestMieru_OnlyAServerNeverHeardLosesItsConnection(t *testing.T) {
	for _, answers := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			via := &pipeDialer{}
			sockets := &mieruSockets{Dialer: via, open: map[io.Closer]struct{}{}}
			conn, err := sockets.DialContext(t.Context(), "tcp", "")
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if answers {
				go func() { _, _ = via.far.Write([]byte("x")) }()
				_, _ = conn.Read(make([]byte, 1))
			}
			time.Sleep(2 * mieruSilence)
			sockets.mu.Lock()
			_, open := sockets.open[conn]
			sockets.mu.Unlock()
			if open != answers {
				t.Errorf("answers %t, connection kept %t", answers, open)
			}
			_ = via.far.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := via.far.Read(make([]byte, 1)); errors.Is(err, io.EOF) == answers {
				t.Errorf("answers %t, far end read %v", answers, err)
			}
		})
	}
}
