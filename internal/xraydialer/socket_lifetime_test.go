//go:build !no_xray

package xraydialer

import (
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"testing"
	"time"
	"weak"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	xrayCtx "github.com/xtls/xray-core/common/ctx"
	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

func TestManagedPacketConnSkipsDatagramReadErrors(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close()
	probe := &datagramErrorConn{Conn: client, readErrors: datagramReadErrors[:]}
	marker, release := registerManagedSocket(func(context.Context, string, string) (net.Conn, error) {
		return probe, nil
	}, socketPolicy{})
	defer release()
	dest := xrayNet.UDPDestination(xrayNet.ParseAddress("entry.test"), 443)
	conn, err := (&managedSystemDialer{}).Dial(t.Context(), nil, dest, &internet.SocketConfig{Interface: marker})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	go func() { _, _ = peer.Write([]byte("reply")) }()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 32)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "reply" {
		t.Fatalf("read after datagram errors = %q, %v", buf[:n], err)
	}
	probe.readErrors = []error{errDatagramFixture}
	if _, err := conn.Read(buf); !errors.Is(err, errDatagramFixture) {
		t.Fatalf("read with unrelated error = %v", err)
	}
	if _, err := conn.Write([]byte("drop")); !errors.Is(err, errDatagramFixture) {
		t.Fatalf("write error = %v", err)
	}
	go func() { _, _ = peer.Write([]byte("still open")) }()
	n, err = conn.Read(buf)
	if err != nil || string(buf[:n]) != "still open" {
		t.Fatalf("read after unrelated I/O errors = %q, %v", buf[:n], err)
	}
}

var errDatagramFixture = errors.New("fixture datagram I/O failure")

type datagramErrorConn struct {
	net.Conn
	readErrors []error
}

func (c *datagramErrorConn) Read(p []byte) (int, error) {
	if len(c.readErrors) == 0 {
		return c.Conn.Read(p)
	}
	err := c.readErrors[0]
	c.readErrors = c.readErrors[1:]
	return 0, &net.OpError{Op: "read", Net: "udp", Err: err}
}

func (*datagramErrorConn) Write([]byte) (int, error) { return 0, errDatagramFixture }

func TestManagedQUICSocketClosesAfterPeerGoesQuiet(t *testing.T) {
	const idle = 300 * time.Millisecond
	client, peer := net.Pipe()
	defer peer.Close()
	marker, release := registerManagedSocket(func(context.Context, string, string) (net.Conn, error) {
		return client, nil
	}, socketPolicy{quicIdle: idle})
	defer release()
	dest := xrayNet.UDPDestination(xrayNet.ParseAddress("entry.test"), 443)
	conn, err := (&managedSystemDialer{}).Dial(t.Context(), nil, dest, &internet.SocketConfig{Interface: marker})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for range 6 {
			if _, err := peer.Write([]byte("x")); err != nil {
				return
			}
			time.Sleep(idle / 4)
		}
	}()
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for range 6 {
		if n, err := conn.Read(make([]byte, 1)); n != 1 || err != nil {
			t.Fatalf("active QUIC carrier read = %d, %v", n, err)
		}
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("silent QUIC carrier read = %v, want local close", err)
	}
}

func TestManagedDownloadUsesEffectiveQUICIdleTimeout(t *testing.T) {
	for _, tc := range []struct {
		fields string
		want   time.Duration
	}{
		{`"finalmask":{"quicParams":{"disableChromeParrot":true,"maxIdleTimeout":4}}`, 4 * time.Second},
		{`"finalmask":{"quicParams":{"disableChromeParrot":true}}`, xrayNet.ConnIdleTimeout},
		{`"finalmask":{"quicParams":{"maxIdleTimeout":4}}`, 30 * time.Second},
		{`"finalmask":{"quicParams":{"disableChromeParrot":true,"maxIdleTimeout":4}},"finalmask":{}`, 30 * time.Second},
	} {
		extra := `{"downloadSettings":{"address":"dl.test","port":443,"network":"xhttp",` + tc.fields + `}}`
		const link = "vless://01234567-89ab-cdef-0123-456789abcdef@127.0.0.1:443?type=xhttp&extra="
		res, err := xrayconfig.BuildConfigWithManagedServerDials([]string{link + url.QueryEscape(extra)}, xrayconfig.BalancerOptions{}, xrayconfig.RoutingProfile{}, "none")
		if err != nil {
			t.Fatal(err)
		}
		host, mask, err := xrayconfig.XHTTPDownloadDial(&res.Config.OutboundConfigs[0])
		if host != "dl.test" || err != nil {
			t.Fatalf("download host = %q, %v", host, err)
		}
		if got := xhttpQUICIdle(mask); got != tc.want {
			t.Errorf("idle timeout for %s = %s, want %s", tc.fields, got, tc.want)
		}
	}
}

func TestManagedReleaseClosesCarrierWithClearedWeakReference(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close()
	marker, release := registerManagedSocket(func(context.Context, string, string) (net.Conn, error) {
		return client, nil
	}, socketPolicy{})
	defer release()
	entry, _ := managedSockets.Load(marker)
	socket := entry.(*managedSocket)
	conn, err := socket.connect(t.Context(), "tcp", "entry.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Simulate collection clearing the weak reference before cleanup runs.
	socket.mu.Lock()
	ref := weak.Make(conn)
	closeCarrier := socket.conns[ref]
	delete(socket.conns, ref)
	socket.conns[weak.Pointer[socketConn]{}] = closeCarrier
	socket.mu.Unlock()

	release()
	_ = peer.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := peer.Write([]byte("retired")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("carrier survived release: %v", err)
	}
}

func TestManagedSocketDropsCallerValuesAfterTheDial(t *testing.T) {
	type callerKey struct{}
	caller := context.WithValue(t.Context(), callerKey{}, "fixture")
	caller = WithRecursionGuard(xrayCtx.ContextWithID(caller, 42), "guard")
	client, peer := net.Pipe()
	defer peer.Close()
	var captured context.Context
	marker, release := registerManagedSocket(func(ctx context.Context, _, _ string) (net.Conn, error) {
		if ctx.Value(callerKey{}) != "fixture" {
			t.Fatal("dial did not receive caller values")
		}
		captured = ctx
		return client, nil
	}, socketPolicy{})
	defer release()
	entry, _ := managedSockets.Load(marker)
	conn, err := entry.(*managedSocket).connect(caller, "tcp", "entry.test:443")
	if err != nil {
		t.Fatal(err)
	}
	if captured.Value(callerKey{}) != nil || RecursionGuard(captured) != "guard" || xrayCtx.IDFromContext(captured) != 42 {
		t.Fatal("dial context did not shed its caller values")
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if captured.Err() != context.Canceled {
		t.Fatalf("closed carrier's context error = %v", captured.Err())
	}
}
