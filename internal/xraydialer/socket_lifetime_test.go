//go:build !no_xray

package xraydialer

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
	"weak"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/testsupport"
	xrayCtx "github.com/xtls/xray-core/common/ctx"
	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

func TestManagedPacketConnSkipsPerDatagramErrors(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close()
	probe := &datagramErrorConn{Conn: client, readErrors: append([]error{datagramSizeError}, datagramPeerErrors[:]...)}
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
	if _, ok := conn.(*xrayNet.PacketConnWrapper).PacketConn.(net.Conn); ok {
		t.Fatal("managed packet connection exposes stream methods")
	}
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
	payload := []byte("drop")
	for _, peerError := range datagramPeerErrors {
		probe.writeError = peerError
		if n, err := conn.Write(payload); n != len(payload) || err != nil {
			t.Fatalf("write with peer error %v = %d, %v", peerError, n, err)
		}
	}
	for _, writeError := range []error{datagramSizeError, errDatagramFixture} {
		probe.writeError = writeError
		if n, err := conn.Write(payload); n != 0 || !errors.Is(err, writeError) {
			t.Fatalf("write with %v = %d, %v", writeError, n, err)
		}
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
	writeError error
}

func (c *datagramErrorConn) Read(p []byte) (int, error) {
	if len(c.readErrors) == 0 {
		return c.Conn.Read(p)
	}
	err := c.readErrors[0]
	c.readErrors = c.readErrors[1:]
	return 0, &net.OpError{Op: "read", Net: "udp", Err: err}
}

func (c *datagramErrorConn) Write([]byte) (int, error) {
	return 0, &net.OpError{Op: "write", Net: "udp", Err: c.writeError}
}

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

func TestManagedQUICReceiveWatchLeavesRoomForLateACK(t *testing.T) {
	const idle = 300 * time.Millisecond
	closed := make(chan struct{})
	received, stop := watchSocketReceive(time.Now().Add(time.Second), idle, func() { close(closed) })
	defer stop()
	received()
	select {
	case <-closed:
		t.Fatal("socket closed before the late ACK")
	case <-time.After(idle + idle/4):
	}
	received()
	select {
	case <-closed:
		t.Fatal("late ACK did not extend the socket lifetime")
	case <-time.After(idle / 2):
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("quiet QUIC socket never closed")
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
		host, _, mask, err := xrayconfig.XHTTPDownloadDial(&res.Config.OutboundConfigs[0])
		if host != "dl.test" || err != nil {
			t.Fatalf("download host = %q, %v", host, err)
		}
		if got := xhttpQUICIdle(mask); got != tc.want {
			t.Errorf("idle timeout for %s = %s, want %s", tc.fields, got, tc.want)
		}
	}
}

func TestManagedTCPSetupWatchFollowsTransportAndDownloadSecurity(t *testing.T) {
	t.Cleanup(testsupport.EnableManagedSockets())
	for _, tc := range []struct {
		name, query, downloadSecurity string
		wantUpload, wantDownload      bool
	}{
		{"clear xhttp", "type=xhttp", "", false, false},
		{"xhttp with secure upload", "type=xhttp&security=tls", "none", true, false},
		{"xhttp with secure download", "type=xhttp", "TLS", false, true},
		{"xhttp with REALITY", "type=xhttp&security=reality&pbk=ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8", "reality", true, true},
		{"WebSocket", "type=ws", "", true, false},
		{"HTTPUpgrade", "type=httpupgrade", "", true, false},
		{"gRPC", "type=grpc", "", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			link := "vless://01234567-89ab-cdef-0123-456789abcdef@entry.test:443?" + tc.query
			extra := `{"downloadSettings":{"address":"dl.test","network":"xhttp","port":443,"security":"` + tc.downloadSecurity + `"}}`
			res, err := xrayconfig.BuildConfigWithManagedServerDials([]string{link + "&extra=" + url.QueryEscape(extra)}, xrayconfig.BalancerOptions{}, xrayconfig.RoutingProfile{}, "none")
			if err != nil {
				t.Fatal(err)
			}
			release, failures, err := BindManagedSockets(res, func(xrayconfig.ServerDialTarget) owntraffic.Dial {
				return (&net.Dialer{}).DialContext
			})
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			if len(failures) != 0 {
				t.Fatal(failures)
			}
			check := func(marker string, want bool) {
				t.Helper()
				entry, ok := managedSockets.Load(marker)
				if !ok {
					t.Fatal("carrier was not registered")
				}
				if got := entry.(*managedSocket).policy.tcpSetup; got != want {
					t.Fatalf("TCP setup watch = %v, want %v", got, want)
				}
			}
			stream := res.Config.OutboundConfigs[0].StreamSetting
			check(stream.SocketSettings.Interface, tc.wantUpload)
			if stream.XHTTPSettings == nil {
				return
			}
			var marked struct {
				DownloadSettings struct {
					Sockopt struct{ Interface string }
				}
			}
			if err := json.Unmarshal(stream.XHTTPSettings.Extra, &marked); err != nil {
				t.Fatal(err)
			}
			check(marked.DownloadSettings.Sockopt.Interface, tc.wantDownload)
		})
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

func TestManagedExplicitCloseStopsRuntimeCleanup(t *testing.T) {
	var stops atomic.Int32
	register := socketCleanup(func(conn *socketConn, closeSocket func() error) func() {
		stop := addSocketCleanup(conn, closeSocket)
		return func() {
			stop()
			stops.Add(1)
		}
	})
	previous := addSocketCleanupHook.Swap(&register)
	t.Cleanup(func() { addSocketCleanupHook.Store(previous) })

	client, peer := net.Pipe()
	defer peer.Close()
	marker, release := registerManagedSocket(func(context.Context, string, string) (net.Conn, error) {
		return client, nil
	}, socketPolicy{})
	defer release()
	entry, _ := managedSockets.Load(marker)
	conn, err := entry.(*managedSocket).connect(t.Context(), "tcp", "entry.test:443")
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if stops := stops.Load(); stops != 1 {
		t.Fatalf("runtime cleanup stopped %d times, want once", stops)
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
