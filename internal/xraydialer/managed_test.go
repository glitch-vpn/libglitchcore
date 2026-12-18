//go:build !no_xray

package xraydialer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/testsupport"
	xrayCtx "github.com/xtls/xray-core/common/ctx"
	xrayNet "github.com/xtls/xray-core/common/net"
	xrayCore "github.com/xtls/xray-core/core"
	xrayProxy "github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	xrayTLS "github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/http2"
)

// Install the atomic-gated dialer once before any test goroutine starts,
// keeping managed sockets off by default so test toggles never race with
// xray's unsynchronised effectiveSystemDialer.
func init() {
	InstallManagedDialer()
}

func TestWindowsDirectSourceKeepsTheInterfacePinAcrossFamilies(t *testing.T) {
	source := xrayNet.ParseAddress("192.0.2.2")
	ipv4 := xrayNet.TCPDestination(xrayNet.ParseAddress("192.0.2.3"), 443)
	ipv6 := xrayNet.TCPDestination(xrayNet.ParseAddress("2001:db8::3"), 443)
	if got := windowsDirectSource(source, ipv6, "Ethernet"); got != nil {
		t.Fatalf("source for IPv6 on a pinned interface = %v, want interface-selected address", got)
	}
	if got := windowsDirectSource(source, ipv4, "Ethernet"); got != source {
		t.Fatalf("source for IPv4 on a pinned interface = %v, want %v", got, source)
	}
	if got := windowsDirectSource(source, ipv6, ""); got != source {
		t.Fatalf("source with no interface pin = %v, want %v", got, source)
	}
}

func TestManagedBindingRefusesBeforeActivation(t *testing.T) {
	res, err := xrayconfig.BuildConfigWithManagedServerDials([]string{"socks5://entry.test:1080"}, xrayconfig.BalancerOptions{}, xrayconfig.RoutingProfile{}, "none")
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = BindManagedSockets(res, func(xrayconfig.ServerDialTarget) owntraffic.Dial {
		t.Fatal("bound a socket while the managed system dialer was disabled")
		return nil
	})
	if !errors.Is(err, owntraffic.Unsupported) {
		t.Fatalf("disabled socket binding = %v", err)
	}
}

func TestCheckedDialDoesNotRetryAnIdentityError(t *testing.T) {
	endpoint := owntraffic.Endpoint{Name: "entry.test", Addresses: []netip.Addr{
		netip.MustParseAddr("3000::12"), netip.MustParseAddr("3000::13"),
	}}
	attempts := 0
	_, err := DialChecked(t.Context(), endpoint, "tcp", "entry.test:443", func(context.Context, string, string) (net.Conn, error) {
		attempts++
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: owntraffic.Identity}
	})
	if !errors.Is(err, owntraffic.Identity) || attempts != 1 {
		t.Fatalf("dial error = %v after %d attempts", err, attempts)
	}
}

func TestManagedErrorDiscardsRecoveredSocketFailures(t *testing.T) {
	tracker := &managedError{}
	conn := managedConn{tracker: tracker}
	tracker.recordSocketAttempt(owntraffic.Unavailable)
	if err := conn.checked(io.EOF); err != io.EOF {
		t.Fatalf("pending socket attempt replaced EOF: %v", err)
	}
	tracker.recordSocketAttempt(nil)
	tracker.SubmitError(errors.New("destination closed"))
	if err := conn.checked(io.EOF); err != owntraffic.Destination {
		t.Fatalf("successful socket left an old error: %v", err)
	}
	tracker.recordSocketAttempt(owntraffic.Unavailable)
	tracker.SubmitError(errors.New("failed to find an available destination"))
	if err := conn.checked(io.EOF); err != owntraffic.Unavailable {
		t.Fatalf("terminal socket failure = %v", err)
	}
}

func TestManagedSocketReleaseCancelsPendingDialsAndClosesCarriers(t *testing.T) {
	first, remote := net.Pipe()
	defer remote.Close()
	second, otherRemote := net.Pipe()
	defer otherRemote.Close()
	started := make(chan struct{})
	marker, release := registerManagedSocket(func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "udp" {
			t.Errorf("socket network = %q", network)
		}
		switch addr {
		case "[3000::12]:53":
			return first, nil
		case "[3000::12]:55":
			return second, nil
		case "[3000::12]:54":
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		default:
			return nil, owntraffic.AddressRejected
		}
	}, socketPolicy{})
	defer release()
	opts := &internet.SocketConfig{Interface: marker}
	dial := func(port xrayNet.Port) (net.Conn, error) {
		return (&managedSystemDialer{}).Dial(t.Context(), nil, xrayNet.UDPDestination(xrayNet.ParseAddress("3000::12"), port), opts)
	}
	conn, err := dial(53)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	other, err := dial(55)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	pending := make(chan error, 1)
	go func() {
		_, err := dial(54)
		pending <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("second dial did not start")
	}
	release()
	select {
	case err := <-pending:
		if !errors.Is(err, owntraffic.Stale) {
			t.Fatalf("retired in-flight dial = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("in-flight dial survived the marker")
	}
	for _, peer := range []net.Conn{remote, otherRemote} {
		_ = peer.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := peer.Write([]byte("retired")); !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("pooled carrier was not closed: %v", err)
		}
	}
	if _, err := dial(53); !errors.Is(err, owntraffic.Stale) {
		t.Fatalf("retired marker could dial: %v", err)
	}
}

func TestManagedSocketClosesOnResetAfterFlowCancels(t *testing.T) {
	client, peer := managedTCPPair(t)
	closed := make(chan struct{})
	socket := &countingCloseConn{Conn: client, onClose: func() { close(closed) }}
	marker, release := registerManagedSocket(func(context.Context, string, string) (net.Conn, error) {
		return socket, nil
	}, socketPolicy{tcpSetup: true})
	defer release()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ctx, tracker := attachManagedError(ctx)
	dest := xrayNet.TCPDestination(xrayNet.ParseAddress("entry.test"), 443)
	conn, err := (&managedSystemDialer{}).Dial(context.WithoutCancel(ctx), nil, dest, &internet.SocketConfig{Interface: marker})
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	tracker.SubmitError(ctx.Err())
	tracker.finish()
	select {
	case <-closed:
		t.Fatal("flow ended the socket")
	default:
	}
	if err := peer.SetLinger(0); err != nil {
		t.Fatal(err)
	}
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, io.EOF) || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read after TCP reset = %v", err)
	}
	select {
	case <-closed:
	default:
		t.Fatal("TCP reset left the socket open")
	}
}

func TestManagedSocketSurvivesDeadlinesAndPeerHalfClose(t *testing.T) {
	budget := shortSocketSetupBudget(t)
	client, peer := managedTCPPair(t)
	marker, release := registerManagedSocket(func(context.Context, string, string) (net.Conn, error) {
		return client, nil
	}, socketPolicy{tcpSetup: true})
	defer release()
	dest := xrayNet.TCPDestination(xrayNet.ParseAddress("entry.test"), 443)
	conn, err := (&managedSystemDialer{}).Dial(t.Context(), nil, dest, &internet.SocketConfig{Interface: marker})
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.SetDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read with expired deadline = %v", err)
	}
	if _, err := conn.Write([]byte("x")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("write with expired deadline = %v", err)
	}
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := peer.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("read after peer half-close = %v", err)
	}
	time.Sleep(budget + 100*time.Millisecond)
	if err := conn.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatalf("write after peer half-close = %v", err)
	}
}

func managedTCPPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	peer, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close() })
	return client, peer
}

func TestManagedSocketDroppedAfterBadCertificateClosesOnGC(t *testing.T) {
	serverTLS, _ := testSelfSignedTLSConfig(t, "entry.test", nil)
	client, peer := managedTCPPair(t)
	closed := make(chan struct{})
	marker, release := registerManagedSocket(func(context.Context, string, string) (net.Conn, error) {
		return &countingCloseConn{Conn: client, onClose: func() { close(closed) }}, nil
	}, socketPolicy{tcpSetup: true})
	defer release()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	serverDone := make(chan error, 1)
	go func() { serverDone <- tls.Server(peer, serverTLS).HandshakeContext(ctx) }()
	err := func() error {
		dest := xrayNet.TCPDestination(xrayNet.ParseAddress("entry.test"), 443)
		conn, err := (&managedSystemDialer{}).Dial(ctx, nil, dest, &internet.SocketConfig{Interface: marker})
		if err != nil {
			return err
		}
		return tls.Client(conn, &tls.Config{ServerName: "wrong.test"}).HandshakeContext(ctx)
	}()
	var certErr *tls.CertificateVerificationError
	if !errors.As(err, &certErr) {
		t.Fatalf("handshake error = %v, want certificate verification failure", err)
	}
	if err := <-serverDone; err == nil {
		t.Fatal("server accepted failed handshake")
	}
	for {
		runtime.GC()
		select {
		case <-closed:
			return
		case <-ctx.Done():
			t.Fatal("dropped TLS socket survived garbage collection")
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func TestManagedTCPBlackholeClosesWithinSetupBudget(t *testing.T) {
	budget := shortSocketSetupBudget(t)
	client, _ := managedTCPPair(t)
	marker, release := registerManagedSocket(func(context.Context, string, string) (net.Conn, error) {
		return client, nil
	}, socketPolicy{tcpSetup: true})
	defer release()
	dest := xrayNet.TCPDestination(xrayNet.ParseAddress("entry.test"), 443)
	conn, err := (&managedSystemDialer{}).Dial(t.Context(), nil, dest, &internet.SocketConfig{Interface: marker})
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(budget + 2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("silent TCP read = %v, want local close at the setup budget", err)
	}
}

func shortSocketSetupBudget(t *testing.T) time.Duration {
	t.Helper()
	const budget = 600 * time.Millisecond
	t.Cleanup(testsupport.SetSocketSetupBudget(budget))
	return budget
}

func TestManagedH3BlackholeStopsQUICTransportWithinSetupBudget(t *testing.T) {
	budget := shortSocketSetupBudget(t)
	blackhole, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blackhole.Close()
	closed := make(chan struct{})
	marker, release := registerManagedSocket(func(ctx context.Context, network, _ string) (net.Conn, error) {
		raw, err := (&net.Dialer{}).DialContext(ctx, network, blackhole.LocalAddr().String())
		if err != nil {
			return nil, err
		}
		return &countingCloseConn{Conn: raw, onClose: func() { close(closed) }}, nil
	}, socketPolicy{quicIdle: 30 * time.Second})
	defer release()
	flow, cancel := context.WithCancel(t.Context())
	defer cancel()
	flow, tracker := attachManagedError(flow)
	dest := xrayNet.UDPDestination(xrayNet.ParseAddress("entry.test"), 443)
	ctx, stop := context.WithTimeout(context.WithoutCancel(flow), budget+2*time.Second)
	defer stop()
	conn, err := (&managedSystemDialer{}).Dial(ctx, nil, dest, &internet.SocketConfig{Interface: marker})
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: conn.(*xrayNet.PacketConnWrapper).PacketConn}
	defer tr.Close()
	dialDone := make(chan error, 1)
	go func() {
		_, err := tr.DialEarly(ctx, conn.RemoteAddr(), &tls.Config{ServerName: "entry.test", NextProtos: []string{"h3"}}, &quic.Config{})
		dialDone <- err
	}()
	if err := blackhole.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := blackhole.ReadFrom(make([]byte, 2048)); err != nil {
		t.Fatalf("blackhole did not receive a QUIC initial packet: %v", err)
	}
	cancel()
	tracker.SubmitError(flow.Err())
	tracker.finish()
	select {
	case err := <-dialDone:
		if err == nil {
			t.Fatal("QUIC handshake unexpectedly succeeded")
		}
	case <-ctx.Done():
		t.Fatal("QUIC handshake outlived the setup budget")
	}
	if _, _, err := tr.ReadNonQUICPacket(ctx, make([]byte, 1)); err == nil || ctx.Err() != nil {
		t.Fatalf("QUIC packet listener did not exit within the setup budget: %v", err)
	}
	select {
	case <-closed:
	default:
		t.Fatal("blackholed QUIC socket remained open")
	}
}

func TestDialCheckedTimesOutBlackholedFirstAddressAndMovesToNext(t *testing.T) {
	endpoint := owntraffic.Endpoint{Name: "entry.test", Addresses: []netip.Addr{
		netip.MustParseAddr("3000::12"), netip.MustParseAddr("3000::13"),
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	var mu sync.Mutex
	var attempts []string
	started := time.Now()
	conn, err := DialChecked(ctx, endpoint, "tcp", "entry.test:443", func(actx context.Context, _, addr string) (net.Conn, error) {
		mu.Lock()
		attempts = append(attempts, addr)
		mu.Unlock()
		if addr == "[3000::12]:443" {
			<-actx.Done()
			return nil, actx.Err()
		}
		local, remote := net.Pipe()
		remote.Close()
		return local, nil
	})
	if err != nil {
		t.Fatalf("DialChecked failed instead of moving to second address: %v (attempts=%v)", err, attempts)
	}
	conn.Close()
	mu.Lock()
	gotAttempts := append([]string(nil), attempts...)
	mu.Unlock()
	if len(gotAttempts) != 2 || gotAttempts[0] != "[3000::12]:443" || gotAttempts[1] != "[3000::13]:443" {
		t.Fatalf("attempts = %v", gotAttempts)
	}
	if elapsed := time.Since(started); elapsed >= 280*time.Millisecond {
		t.Fatalf("blackholed first address spent %s of 300ms budget", elapsed)
	}
}

func TestDialCheckedTimesOutLastAddressWithinRemainingBudget(t *testing.T) {
	endpoint := owntraffic.Endpoint{Name: "entry.test", Addresses: []netip.Addr{
		netip.MustParseAddr("3000::12"), netip.MustParseAddr("3000::13"),
	}}
	unblock := make(chan struct{})
	lateClosed := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-unblock:
		default:
			close(unblock)
		}
	})

	ctx, cancel := context.WithTimeout(t.Context(), 180*time.Millisecond)
	defer cancel()
	lastAttemptCh := make(chan context.Context, 1)
	started := time.Now()
	_, err := DialChecked(ctx, endpoint, "tcp", "entry.test:443", func(actx context.Context, _, addr string) (net.Conn, error) {
		if addr == "[3000::12]:443" {
			time.Sleep(50 * time.Millisecond)
			return nil, owntraffic.Unavailable
		}
		lastAttemptCh <- actx
		<-unblock // ignores cancellation
		local, remote := net.Pipe()
		remote.Close()
		return &countingCloseConn{Conn: local, onClose: func() { close(lateClosed) }}, nil
	})
	elapsed := time.Since(started)
	if !errors.Is(err, owntraffic.Unavailable) {
		t.Fatalf("DialChecked last-address timeout = %v, want Unavailable", err)
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("last address was not cut at remaining budget: elapsed=%s", elapsed)
	}
	select {
	case lastAttemptCtx := <-lastAttemptCh:
		if lastAttemptCtx == nil || lastAttemptCtx == ctx {
			t.Fatal("last address did not receive its own attempt context")
		}
	case <-time.After(time.Second):
		t.Fatal("last address dial never started")
	}

	close(unblock)
	select {
	case <-lateClosed:
	case <-time.After(time.Second):
		t.Fatal("late connection from timed-out last address was not closed")
	}
}

func TestManagedSocketUnwrapsToRawTCPConnForVisionSplice(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			defer c.Close()
			_, _ = io.Copy(io.Discard, c)
		}
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	wantTCP := raw.(*net.TCPConn)

	// Wrap with attemptConn (multi-address DialChecked) -> socketConn -> xray TLS -> stat.CounterConnection.
	wrapped := &attemptConn{Conn: wantTCP, release: func() {}}
	marker, release := registerManagedSocket(func(context.Context, string, string) (net.Conn, error) {
		return wrapped, nil
	}, socketPolicy{})
	defer release()
	managed, err := (&managedSystemDialer{}).Dial(t.Context(), nil, xrayNet.TCPDestination(xrayNet.ParseAddress("entry.test"), 443), &internet.SocketConfig{Interface: marker})
	if err != nil {
		t.Fatal(err)
	}
	defer managed.Close()
	tlsWrapped := xrayTLS.Client(managed, &tls.Config{ServerName: "entry.test"})
	statWrapped := &stat.CounterConnection{Connection: tlsWrapped}

	got, _, _ := xrayProxy.UnwrapRawConn(statWrapped)
	if got != wantTCP {
		t.Fatalf("UnwrapRawConn = %T (%p), want *net.TCPConn (%p)", got, got, wantTCP)
	}
}

func TestFlowTrackersDoNotOverwriteOrDeleteExistingEntry(t *testing.T) {
	var notified atomic.Int32
	outerBase := WithRecursionGuard(xrayCtx.ContextWithID(t.Context(), 42), "outer")
	outerBase = WithOutboundDialObserver(outerBase, func(*xrayCore.Instance, string) { notified.Add(1) })
	outerCtx, outer := attachManagedError(outerBase)
	defer outer.finish()
	if outer.flowID != 42 {
		t.Fatalf("outer flowID = %d, want 42", outer.flowID)
	}

	// Simulate a chain hop's DialManaged running with the outer flow's context and ID.
	innerCtx, inner := attachManagedError(outerCtx)
	if inner.flowID == outer.flowID {
		inner.finish()
		t.Fatalf("inner tracker reused occupied outer flowID %d", outer.flowID)
	}
	idOnlyOuter := xrayCtx.ContextWithID(t.Context(), outer.flowID)
	if got := flowTrackerFor(idOnlyOuter); got != outer {
		inner.finish()
		t.Fatalf("outer tracker entry overwritten: got %p, want %p", got, outer)
	}
	if got := RecursionGuard(idOnlyOuter); got != "outer" {
		inner.finish()
		t.Fatalf("RecursionGuard(idOnlyOuter) = %v, want outer", got)
	}
	t.Cleanup(testsupport.EnableManagedSockets())
	NotifyOutboundDial(idOnlyOuter, &xrayCore.Instance{}, "proxy")
	if notified.Load() != 1 {
		inner.finish()
		t.Fatalf("NotifyOutboundDial(idOnlyOuter) calls = %d, want 1", notified.Load())
	}
	idOnlyInner := xrayCtx.ContextWithID(t.Context(), inner.flowID)
	if got := flowTrackerFor(idOnlyInner); got != inner || xrayCtx.IDFromContext(innerCtx) != inner.flowID {
		inner.finish()
		t.Fatalf("inner tracker not bound to fresh ID %d", inner.flowID)
	}

	inner.finish()
	if got := flowTrackerFor(idOnlyOuter); got != outer {
		t.Fatalf("inner finish deleted outer tracker entry: got %p, want %p", got, outer)
	}

	outer.finish()
	if got := flowTrackerFor(idOnlyOuter); got != nil {
		t.Fatalf("outer finish left entry behind: %p", got)
	}

	// Reusing ID 42 after outer finishes must not be deleted by a repeat outer.finish().
	_, third := attachManagedError(xrayCtx.ContextWithID(t.Context(), 42))
	defer third.finish()
	outer.finish()
	if got := flowTrackerFor(idOnlyOuter); got != third {
		t.Fatalf("repeat outer finish deleted replacement tracker: got %p, want %p", got, third)
	}
}

func TestNotifyOutboundDialReturnsImmediatelyWhenManagedSocketsDisabled(t *testing.T) {
	var calls atomic.Int32
	ctx := WithOutboundDialObserver(t.Context(), func(*xrayCore.Instance, string) { calls.Add(1) })
	inst := &xrayCore.Instance{}

	NotifyOutboundDial(ctx, inst, "proxy")
	if calls.Load() != 0 {
		t.Fatalf("NotifyOutboundDial invoked observer %d times while managed sockets were disabled", calls.Load())
	}

	t.Cleanup(testsupport.EnableManagedSockets())
	NotifyOutboundDial(ctx, inst, "proxy")
	if calls.Load() != 1 {
		t.Fatalf("NotifyOutboundDial calls while enabled = %d, want 1", calls.Load())
	}
}

func TestEnableManagedSocketsToggleDoesNotRaceConcurrentDials(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	dest := xrayNet.TCPDestination(xrayNet.IPAddress(addr.IP), xrayNet.Port(addr.Port))

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if c, err := internet.DialSystem(t.Context(), dest, nil); err == nil {
						_ = c.Close()
					}
				}
			}
		}()
	}
	for range 50 {
		testsupport.EnableManagedSockets()()
	}
	close(stop)
	wg.Wait()
}

type countingCloseConn struct {
	net.Conn
	once    sync.Once
	onClose func()
}

func (c *countingCloseConn) Close() error {
	c.once.Do(c.onClose)
	return c.Conn.Close()
}

func testSelfSignedTLSConfig(t *testing.T, serverName string, nextProtos []string) (*tls.Config, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: serverName},
		DNSNames:     []string{serverName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	srvCfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   nextProtos,
	}
	cliCfg := &tls.Config{
		RootCAs:    pool,
		ServerName: serverName,
		NextProtos: nextProtos,
	}
	return srvCfg, cliCfg
}

func TestManagedHTTPTransportSharedH2AndEarlyCancelH1H2(t *testing.T) {
	t.Run("h2_cold_concurrent", func(t *testing.T) {
		srvCfg, cliCfg := testSelfSignedTLSConfig(t, "entry.test", []string{"h2"})
		ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		var dialOwner atomic.Value
		dialOwner.Store("")
		otherDone := make(chan struct{})
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			who := r.URL.Query().Get("flow")
			if who == dialOwner.Load().(string) {
				// Wait for the other flow to complete, then reset the dialler's stream before writing headers.
				select {
				case <-otherDone:
				case <-time.After(3 * time.Second):
				}
				panic(http.ErrAbortHandler)
			}
			_, _ = io.WriteString(w, "ok-"+who)
		})}
		if err := http2.ConfigureServer(srv, &http2.Server{}); err != nil {
			t.Fatal(err)
		}
		defer srv.Close()
		go func() { _ = srv.Serve(ln) }()

		type flowNameKey struct{}
		var dials, open atomic.Int32
		marker, release := registerManagedSocket(func(ctx context.Context, network, _ string) (net.Conn, error) {
			if name, _ := ctx.Value(flowNameKey{}).(string); name != "" {
				dialOwner.Store(name)
			}
			time.Sleep(40 * time.Millisecond)
			raw, err := (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
			if err != nil {
				return nil, err
			}
			dials.Add(1)
			open.Add(1)
			return &countingCloseConn{Conn: raw, onClose: func() { open.Add(-1) }}, nil
		}, socketPolicy{tcpSetup: true})
		defer release()

		tr := &http2.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				c, err := (&managedSystemDialer{}).Dial(ctx, nil, xrayNet.TCPDestination(xrayNet.ParseAddress("entry.test"), 443), &internet.SocketConfig{Interface: marker})
				if err != nil {
					return nil, err
				}
				tc := tls.Client(c, cliCfg.Clone())
				if err := tc.HandshakeContext(ctx); err != nil {
					return nil, err
				}
				return tc, nil
			},
		}
		defer tr.CloseIdleConnections()

		startFlow := func(name string) chan error {
			errCh := make(chan error, 1)
			go func() {
				ctx := context.WithValue(t.Context(), flowNameKey{}, name)
				ctx, tracker := attachManagedError(ctx)
				req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://entry.test/?flow="+name, nil)
				resp, err := tr.RoundTrip(req)
				if err != nil {
					tracker.SubmitError(err)
					tracker.finish()
					errCh <- err
					return
				}
				_, rerr := io.ReadAll(resp.Body)
				resp.Body.Close()
				tracker.finish()
				errCh <- rerr
			}()
			return errCh
		}

		errA := startFlow("A")
		time.Sleep(5 * time.Millisecond)
		errB := startFlow("B")

		// Wait for whichever flow is NOT the dialler to finish, then signal the dialler's reset.
		var gotA, gotB error
		select {
		case gotA = <-errA:
			close(otherDone)
			gotB = <-errB
		case gotB = <-errB:
			close(otherDone)
			gotA = <-errA
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for non-dialler flow")
		}
		owner := dialOwner.Load().(string)
		if owner == "A" && gotB != nil {
			t.Fatalf("flow B failed when dialler A reset: %v", gotB)
		}
		if owner == "B" && gotA != nil {
			t.Fatalf("flow A failed when dialler B reset: %v", gotA)
		}
		// A third flow must reuse the surviving shared h2 connection.
		ctxC, trackerC := attachManagedError(t.Context())
		reqC, _ := http.NewRequestWithContext(ctxC, http.MethodGet, "https://entry.test/?flow=C", nil)
		respC, err := tr.RoundTrip(reqC)
		if err != nil {
			t.Fatalf("flow C failed after dialler error: %v", err)
		}
		bodyC, _ := io.ReadAll(respC.Body)
		respC.Body.Close()
		trackerC.finish()
		if string(bodyC) != "ok-C" || dials.Load() != 1 || open.Load() != 1 {
			t.Fatalf("body=%q dials=%d open=%d, want ok-C, 1, 1", bodyC, dials.Load(), open.Load())
		}
	})

	t.Run("h2_dialler_leaves_early", func(t *testing.T) {
		srvCfg, cliCfg := testSelfSignedTLSConfig(t, "entry.test", []string{"h2"})
		ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "ok-"+r.URL.Query().Get("flow"))
		})}
		if err := http2.ConfigureServer(srv, &http2.Server{}); err != nil {
			t.Fatal(err)
		}
		defer srv.Close()
		go func() { _ = srv.Serve(ln) }()

		var dials, open atomic.Int32
		dialStarted := make(chan struct{})
		releaseDial := make(chan struct{})
		var dialOnce sync.Once
		marker, release := registerManagedSocket(func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialOnce.Do(func() { close(dialStarted) })
			<-releaseDial
			raw, err := (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
			if err != nil {
				return nil, err
			}
			dials.Add(1)
			open.Add(1)
			return &countingCloseConn{Conn: raw, onClose: func() { open.Add(-1) }}, nil
		}, socketPolicy{tcpSetup: true})
		defer release()

		tr := &http2.Transport{
			DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
				c, err := (&managedSystemDialer{}).Dial(ctx, nil, xrayNet.TCPDestination(xrayNet.ParseAddress("entry.test"), 443), &internet.SocketConfig{Interface: marker})
				if err != nil {
					return nil, err
				}
				tc := tls.Client(c, cliCfg.Clone())
				if err := tc.HandshakeContext(ctx); err != nil {
					return nil, err
				}
				return tc, nil
			},
		}
		defer tr.CloseIdleConnections()

		// Flow A starts the dial, then cancels while the dial is in flight.
		ctxA, cancelA := context.WithCancel(t.Context())
		ctxA, trackerA := attachManagedError(ctxA)
		doneA := make(chan error, 1)
		go func() {
			req, _ := http.NewRequestWithContext(ctxA, http.MethodGet, "https://entry.test/?flow=A", nil)
			resp, err := tr.RoundTrip(req)
			if err != nil {
				trackerA.SubmitError(err)
				trackerA.finish()
				doneA <- err
				return
			}
			resp.Body.Close()
			trackerA.finish()
			doneA <- nil
		}()

		<-dialStarted
		cancelA()
		if err := <-doneA; err == nil {
			t.Fatal("expected cancelled flow A to error")
		}

		// Flow B joins the in-flight dial before it completes.
		ctxB, trackerB := attachManagedError(t.Context())
		doneB := make(chan string, 1)
		errB := make(chan error, 1)
		go func() {
			req, _ := http.NewRequestWithContext(ctxB, http.MethodGet, "https://entry.test/?flow=B", nil)
			resp, err := tr.RoundTrip(req)
			if err != nil {
				trackerB.SubmitError(err)
				trackerB.finish()
				errB <- err
				return
			}
			b, rerr := io.ReadAll(resp.Body)
			resp.Body.Close()
			trackerB.finish()
			if rerr != nil {
				errB <- rerr
				return
			}
			doneB <- string(b)
		}()
		time.Sleep(20 * time.Millisecond)
		close(releaseDial)

		select {
		case err := <-errB:
			t.Fatalf("flow B failed after dialler A left early: %v", err)
		case body := <-doneB:
			if body != "ok-B" || dials.Load() != 1 || open.Load() != 1 {
				t.Fatalf("body=%q dials=%d open=%d, want ok-B, 1, 1", body, dials.Load(), open.Load())
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for flow B")
		}
	})

	t.Run("h1_dialler_leaves_early", func(t *testing.T) {
		srvCfg, cliCfg := testSelfSignedTLSConfig(t, "entry.test", []string{"http/1.1"})
		ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "ok-"+r.URL.Query().Get("flow"))
		})}
		defer srv.Close()
		go func() { _ = srv.Serve(ln) }()

		var dials, open atomic.Int32
		dialStarted := make(chan struct{})
		releaseDial := make(chan struct{})
		var dialOnce sync.Once
		marker, release := registerManagedSocket(func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialOnce.Do(func() { close(dialStarted) })
			<-releaseDial
			raw, err := (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
			if err != nil {
				return nil, err
			}
			dials.Add(1)
			open.Add(1)
			return &countingCloseConn{Conn: raw, onClose: func() { open.Add(-1) }}, nil
		}, socketPolicy{tcpSetup: true})
		defer release()

		tr := &http.Transport{
			DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				c, err := (&managedSystemDialer{}).Dial(ctx, nil, xrayNet.TCPDestination(xrayNet.ParseAddress("entry.test"), 443), &internet.SocketConfig{Interface: marker})
				if err != nil {
					return nil, err
				}
				tc := tls.Client(c, cliCfg.Clone())
				if err := tc.HandshakeContext(ctx); err != nil {
					return nil, err
				}
				return tc, nil
			},
		}
		defer tr.CloseIdleConnections()

		// Flow A starts the h1 dial, then cancels before it finishes; dialConnFor puts the established conn into the idle pool.
		ctxA, cancelA := context.WithCancel(t.Context())
		ctxA, trackerA := attachManagedError(ctxA)
		doneA := make(chan error, 1)
		go func() {
			req, _ := http.NewRequestWithContext(ctxA, http.MethodGet, "https://entry.test/?flow=A", nil)
			resp, err := tr.RoundTrip(req)
			if err != nil {
				trackerA.SubmitError(err)
				trackerA.finish()
				doneA <- err
				return
			}
			resp.Body.Close()
			trackerA.finish()
			doneA <- nil
		}()

		<-dialStarted
		cancelA()
		if err := <-doneA; err == nil {
			t.Fatal("expected cancelled h1 flow A to error")
		}
		close(releaseDial)
		// Wait briefly for dialConnFor to finish TLS and place the conn in the idle pool.
		deadline := time.Now().Add(2 * time.Second)
		for open.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(30 * time.Millisecond)

		var gotReused atomic.Bool
		ctxB, trackerB := attachManagedError(t.Context())
		ctxB = httptrace.WithClientTrace(ctxB, &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) { gotReused.Store(info.Reused) },
		})
		reqB, _ := http.NewRequestWithContext(ctxB, http.MethodGet, "https://entry.test/?flow=B", nil)
		respB, err := tr.RoundTrip(reqB)
		if err != nil {
			t.Fatalf("h1 flow B failed after dialler A left early: %v", err)
		}
		bodyB, err := io.ReadAll(respB.Body)
		respB.Body.Close()
		trackerB.finish()
		if err != nil || string(bodyB) != "ok-B" || dials.Load() != 1 || open.Load() != 1 || !gotReused.Load() {
			t.Fatalf("body=%q err=%v dials=%d open=%d reused=%v, want ok-B, nil, 1, 1, true", bodyB, err, dials.Load(), open.Load(), gotReused.Load())
		}
	})

	t.Run("h2_dialler_leaves_early_during_tls_handshake", func(t *testing.T) {
		srvCfg, cliCfg := testSelfSignedTLSConfig(t, "entry.test", []string{"h2"})
		ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "ok-"+r.URL.Query().Get("flow"))
		})}
		if err := http2.ConfigureServer(srv, &http2.Server{}); err != nil {
			t.Fatal(err)
		}
		defer srv.Close()
		go func() { _ = srv.Serve(ln) }()

		var dials, open atomic.Int32
		tcpDone := make(chan struct{})
		releaseTLS := make(chan struct{})
		var tcpOnce sync.Once
		marker, release := registerManagedSocket(func(ctx context.Context, network, _ string) (net.Conn, error) {
			raw, err := (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
			if err != nil {
				return nil, err
			}
			dials.Add(1)
			open.Add(1)
			return &countingCloseConn{Conn: raw, onClose: func() { open.Add(-1) }}, nil
		}, socketPolicy{tcpSetup: true})
		defer release()

		tr := &http2.Transport{
			DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
				c, err := (&managedSystemDialer{}).Dial(ctx, nil, xrayNet.TCPDestination(xrayNet.ParseAddress("entry.test"), 443), &internet.SocketConfig{Interface: marker})
				if err != nil {
					return nil, err
				}
				// Pause the handshake after the managed TCP dial returns.
				tcpOnce.Do(func() { close(tcpDone) })
				<-releaseTLS
				tc := tls.Client(c, cliCfg.Clone())
				if err := tc.HandshakeContext(ctx); err != nil {
					return nil, err
				}
				return tc, nil
			},
		}
		defer tr.CloseIdleConnections()

		ctxA, cancelA := context.WithCancel(t.Context())
		ctxA, trackerA := attachManagedError(ctxA)
		doneA := make(chan error, 1)
		go func() {
			req, _ := http.NewRequestWithContext(ctxA, http.MethodGet, "https://entry.test/?flow=A", nil)
			resp, err := tr.RoundTrip(req)
			if err != nil {
				trackerA.SubmitError(err)
				trackerA.finish()
				doneA <- err
				return
			}
			resp.Body.Close()
			trackerA.finish()
			doneA <- nil
		}()

		<-tcpDone
		cancelA()
		if err := <-doneA; err == nil {
			t.Fatal("expected cancelled flow A to error")
		}

		ctxB, trackerB := attachManagedError(t.Context())
		doneB := make(chan string, 1)
		errB := make(chan error, 1)
		go func() {
			req, _ := http.NewRequestWithContext(ctxB, http.MethodGet, "https://entry.test/?flow=B", nil)
			resp, err := tr.RoundTrip(req)
			if err != nil {
				trackerB.SubmitError(err)
				trackerB.finish()
				errB <- err
				return
			}
			b, rerr := io.ReadAll(resp.Body)
			resp.Body.Close()
			trackerB.finish()
			if rerr != nil {
				errB <- rerr
				return
			}
			doneB <- string(b)
		}()
		time.Sleep(20 * time.Millisecond)
		close(releaseTLS)

		select {
		case err := <-errB:
			t.Fatalf("flow B failed when dialler A cancelled mid-TLS-handshake: %v", err)
		case body := <-doneB:
			if body != "ok-B" || dials.Load() != 1 || open.Load() != 1 {
				t.Fatalf("body=%q dials=%d open=%d, want ok-B, 1, 1", body, dials.Load(), open.Load())
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for flow B")
		}
	})
}
