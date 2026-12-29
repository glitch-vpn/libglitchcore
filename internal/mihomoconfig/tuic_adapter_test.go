package mihomoconfig

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/qlog"
	"github.com/metacubex/quic-go/qlogwriter"
	"github.com/metacubex/tls"
)

// tuicVersions are settings under which a flow asks nothing of its server
// before it opens.
var tuicVersions = map[string]map[string]any{
	"4": {"type": "tuic", "token": "pw", "fast-open": true},
	"5": {"type": "tuic", "uuid": "6f1b1e1e-0000-4000-8000-000000000001", "password": "pw"},
}

func tuicTo(t *testing.T, server net.Addr, version map[string]any) C.Proxy {
	t.Helper()
	settings := maps.Clone(version)
	maps.Copy(settings, map[string]any{"name": "p", "server": "127.0.0.1", "port": server.(*net.UDPAddr).Port, "skip-cert-verify": true})
	proxy, err := parseAdapter(settings, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close() })
	return proxy
}

// quicServer takes connections and answers nothing on them.
func quicServer(t *testing.T) (net.Addr, <-chan *quic.Conn) {
	t.Helper()
	certificate, key, _, err := ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair([]byte(certificate), []byte(key))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}, NextProtos: []string{"h3"}},
		&quic.Config{EnableDatagrams: true, MaxIncomingStreams: 100, MaxIncomingUniStreams: 100})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	accepted := make(chan *quic.Conn, 16)
	go func() {
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()
	return listener.Addr(), accepted
}

func nextConnection(t *testing.T, accepted <-chan *quic.Conn) *quic.Conn {
	t.Helper()
	select {
	case conn := <-accepted:
		return conn
	case <-time.After(5 * time.Second):
		t.Fatal("no connection came to the server")
		return nil
	}
}

func dialTUIC(proxy C.Proxy) (C.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return proxy.DialContext(ctx, &C.Metadata{NetWork: C.TCP, Host: "site.example", DstPort: 443})
}

func TestTUIC_TheServerHearsOfTheClose(t *testing.T) {
	for version, settings := range tuicVersions {
		t.Run(version, func(t *testing.T) {
			server, accepted := quicServer(t)
			proxy := tuicTo(t, server, settings)
			if _, err := dialTUIC(proxy); err != nil {
				t.Fatal(err)
			}
			streams := nextConnection(t, accepted)
			if _, err := proxy.ListenPacketContext(t.Context(), &C.Metadata{NetWork: C.UDP, DstIP: netip.MustParseAddr("192.0.2.53"), DstPort: 53}); err != nil {
				t.Fatal(err)
			}
			datagrams := nextConnection(t, accepted)
			_ = proxy.Close()
			for carried, conn := range map[string]*quic.Conn{"streams": streams, "datagrams": datagrams} {
				select {
				case <-conn.Context().Done():
				case <-time.After(3 * time.Second):
					t.Errorf("the connection of the %s is still up", carried)
					continue
				}
				var closed *quic.ApplicationError
				if err := context.Cause(conn.Context()); !errors.As(err, &closed) || !closed.Remote {
					t.Errorf("the connection of the %s ended with %v, want the client's close", carried, err)
				}
			}
			if _, err := dialTUIC(proxy); err == nil {
				t.Error("a closed outbound dials")
			}
			select {
			case <-accepted:
				t.Error("a closed outbound made another connection")
			case <-time.After(200 * time.Millisecond):
			}
		})
	}
}

func TestTUIC_AStalledCloseDoesNotHoldTheNextConnection(t *testing.T) {
	server, accepted := quicServer(t)
	proxy := tuicTo(t, server, tuicVersions["5"])
	outbound := proxy.Adapter().(*tuicAdapter)

	stalled, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	var first atomic.Bool
	trace := tuicCloseTrace(func() {
		if first.CompareAndSwap(false, true) {
			close(stalled)
			<-release
		}
	})
	// Stall the first close before it sends its packet, whichever the map yields.
	config := &quic.Config{
		Tracer: func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return trace },
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for range 2 {
		if _, err := outbound.connect(ctx, func(ctx context.Context) (*quic.Conn, error) {
			return quic.DialAddr(ctx, server.String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, config)
		}); err != nil {
			t.Fatal(err)
		}
	}
	a, b := nextConnection(t, accepted), nextConnection(t, accepted)

	closed := make(chan struct{})
	go func() {
		defer close(closed)
		_ = proxy.Close()
	}()
	select {
	case <-stalled:
	case <-time.After(3 * time.Second):
		t.Fatal("no connection tried to close")
	}
	select {
	case <-a.Context().Done():
	case <-b.Context().Done():
	case <-time.After(3 * time.Second):
		t.Fatal("the second connection waited for the stalled one")
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("the outbound waited for the stalled connection")
	}
}

type tuicCloseTrace func()

func (t tuicCloseTrace) AddProducer() qlogwriter.Recorder { return t }
func (tuicCloseTrace) SupportsSchemas(string) bool        { return true }
func (tuicCloseTrace) Close() error                       { return nil }

func (t tuicCloseTrace) RecordEvent(event qlogwriter.Event) {
	if event, ok := event.(qlog.ConnectionClosed); ok && event.Initiator == qlog.InitiatorLocal {
		t()
	}
}

func TestTUIC_CloseEndsADialUnderWay(t *testing.T) {
	for version, settings := range tuicVersions {
		t.Run(version, func(t *testing.T) {
			silent, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer silent.Close()
			proxy := tuicTo(t, silent.LocalAddr(), settings)
			dialed := make(chan error, 1)
			go func() {
				_, err := dialTUIC(proxy)
				dialed <- err
			}()
			packet := make([]byte, 2048)
			_ = silent.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, client, err := silent.ReadFrom(packet)
			if err != nil {
				t.Fatal(err)
			}
			began := time.Now()
			_ = proxy.Close()
			select {
			case err := <-dialed:
				if err == nil {
					t.Error("the dial got a connection")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("the dial goes on after the close")
			}
			if took := time.Since(began); took > time.Second {
				t.Errorf("the close and the dial's end took %v", took)
			}
			// The client's port is free once its socket is closed.
			for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
				again, err := net.ListenPacket("udp", fmt.Sprintf("0.0.0.0:%d", client.(*net.UDPAddr).Port))
				if err == nil {
					_ = again.Close()
					return
				}
				if time.Now().After(deadline) {
					t.Fatalf("the client's socket is still open: %v", err)
				}
			}
		})
	}
}

func TestTUIC_FlowsShareAConnectionAndGetAnotherAfterABreak(t *testing.T) {
	for version, settings := range tuicVersions {
		t.Run(version, func(t *testing.T) {
			server, accepted := quicServer(t)
			proxy := tuicTo(t, server, settings)
			for range 3 {
				if _, err := dialTUIC(proxy); err != nil {
					t.Fatal(err)
				}
			}
			first := nextConnection(t, accepted)
			if len(accepted) != 0 {
				t.Error("three flows made more than one connection")
			}
			_ = first.CloseWithError(0, "")
			for deadline := time.Now().Add(5 * time.Second); len(accepted) == 0; time.Sleep(10 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("no other connection after the break")
				}
				_, _ = dialTUIC(proxy)
			}
			if err := nextConnection(t, accepted).Context().Err(); err != nil {
				t.Errorf("the connection after the break ended: %v", err)
			}
		})
	}
}

// A mihomo that keeps its clients elsewhere fails here, and every TUIC server
// with an error.
func TestTUIC_AnOutboundOfAnotherShapeIsAnError(t *testing.T) {
	other := adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(outbound.NewDirect()))
	if err := endWithOutbound(other); err == nil || !strings.Contains(err.Error(), "mihomo's TUIC outbound") {
		t.Errorf("got %v", err)
	}
}
