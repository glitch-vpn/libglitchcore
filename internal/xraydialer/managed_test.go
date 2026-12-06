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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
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
	EnableManagedSockets()
	DisableManagedSockets()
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
	started := make(chan struct{})
	marker, release := registerManagedSocket(func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "udp" {
			t.Errorf("socket network = %q", network)
		}
		switch addr {
		case "[3000::12]:53":
			return first, nil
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
	_ = remote.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := remote.Write([]byte("retired")); !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("pooled carrier was not closed: %v", err)
	}
	if _, err := dial(53); !errors.Is(err, owntraffic.Stale) {
		t.Fatalf("retired marker could dial: %v", err)
	}
}

func TestRawManagedSocketClosesWithItsCallingFlow(t *testing.T) {
	first, remote := net.Pipe()
	defer remote.Close()
	marker, release := registerManagedSocket(func(context.Context, string, string) (net.Conn, error) {
		return first, nil
	}, socketPolicy{closeWithCaller: true, replaceOnRetry: true})
	defer release()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	opts := &internet.SocketConfig{Interface: marker}
	_, err := (&managedSystemDialer{}).Dial(ctx, nil, xrayNet.TCPDestination(xrayNet.ParseAddress("entry.test"), 443), opts)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	_ = remote.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := remote.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("socket survived a failed flow: %v", err)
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
	}, socketPolicy{closeWithCaller: true, replaceOnRetry: true})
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

func TestManagedSocketRetriesReplacePreviousAndSubmitErrorClosesImmediately(t *testing.T) {
	var open, maxOpen atomic.Int32
	marker, release := registerManagedSocket(func(context.Context, string, string) (net.Conn, error) {
		c, peer := net.Pipe()
		peer.Close()
		cur := open.Add(1)
		for {
			prev := maxOpen.Load()
			if cur <= prev || maxOpen.CompareAndSwap(prev, cur) {
				break
			}
		}
		return &countingCloseConn{Conn: c, onClose: func() { open.Add(-1) }}, nil
	}, socketPolicy{closeWithCaller: true, replaceOnRetry: true})
	defer release()

	ctx, tracker := attachManagedError(t.Context())
	defer tracker.finish()
	opts := &internet.SocketConfig{Interface: marker}
	for range 5 {
		if _, err := (&managedSystemDialer{}).Dial(ctx, nil, xrayNet.TCPDestination(xrayNet.ParseAddress("entry.test"), 443), opts); err != nil {
			t.Fatal(err)
		}
	}
	if maxOpen.Load() != 1 || open.Load() != 1 {
		t.Fatalf("retries accumulated sockets: open=%d maxOpen=%d, want 1", open.Load(), maxOpen.Load())
	}
	tracker.SubmitError(errors.New("x509: certificate signed by unknown authority"))
	if open.Load() != 0 {
		t.Fatalf("failed handshake left %d open sockets", open.Load())
	}
}

func TestManagedHTTPSocketReleasedAfterGotConnSurvivesSubmitError(t *testing.T) {
	var open atomic.Int32
	marker, release := registerManagedSocket(func(context.Context, string, string) (net.Conn, error) {
		c, peer := net.Pipe()
		peer.Close()
		open.Add(1)
		return &countingCloseConn{Conn: c, onClose: func() { open.Add(-1) }}, nil
	}, socketPolicy{requireHTTPGotConn: true})
	defer release()

	ctx, tracker := attachManagedError(t.Context())
	opts := &internet.SocketConfig{Interface: marker}
	conn, err := (&managedSystemDialer{}).Dial(ctx, nil, xrayNet.TCPDestination(xrayNet.ParseAddress("entry.test"), 443), opts)
	if err != nil {
		t.Fatal(err)
	}
	trace := httptrace.ContextClientTrace(ctx)
	if trace == nil || trace.GotConn == nil {
		t.Fatal("missing httptrace GotConn hook")
	}
	trace.GotConn(httptrace.GotConnInfo{Conn: conn, Reused: false})

	tracker.SubmitError(errors.New("upstream 502"))
	tracker.finish()
	if open.Load() != 1 {
		t.Fatalf("shared HTTP socket closed after GotConn: open=%d, want 1", open.Load())
	}
	_ = conn.Close()
	if open.Load() != 0 {
		t.Fatalf("socket stayed open after transport closed it: open=%d", open.Load())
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
	EnableManagedSockets()
	NotifyOutboundDial(idOnlyOuter, &xrayCore.Instance{}, "proxy")
	DisableManagedSockets()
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

	EnableManagedSockets()
	defer DisableManagedSockets()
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
		EnableManagedSockets()
		DisableManagedSockets()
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

type fakeAddrConn struct {
	net.Conn
	local  net.Addr
	remote net.Addr
}

func (c fakeAddrConn) LocalAddr() net.Addr  { return c.local }
func (c fakeAddrConn) RemoteAddr() net.Addr { return c.remote }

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

func TestManagedHTTPSocketDetachesFromOwnerOnOtherFlowGotConnAndReused(t *testing.T) {
	var open atomic.Int32
	marker, release := registerManagedSocket(func(context.Context, string, string) (net.Conn, error) {
		c, peer := net.Pipe()
		peer.Close()
		open.Add(1)
		return &countingCloseConn{Conn: c, onClose: func() { open.Add(-1) }}, nil
	}, socketPolicy{requireHTTPGotConn: true})
	defer release()

	opts := &internet.SocketConfig{Interface: marker}
	for _, reused := range []bool{false, true} {
		ctxOwner, owner := attachManagedError(t.Context())
		ctxOther, other := attachManagedError(t.Context())
		conn, err := (&managedSystemDialer{}).Dial(ctxOwner, nil, xrayNet.TCPDestination(xrayNet.ParseAddress("entry.test"), 443), opts)
		if err != nil {
			t.Fatal(err)
		}
		// Another flow gets GotConn naming owner's socket (with Reused=false or Reused=true).
		httptrace.ContextClientTrace(ctxOther).GotConn(httptrace.GotConnInfo{Conn: conn, Reused: reused})
		owner.SubmitError(errors.New("owner stream reset"))
		owner.finish()
		other.finish()
		if open.Load() != 1 {
			t.Fatalf("reused=%v: owner closed socket after other flow GotConn (open=%d)", reused, open.Load())
		}
		_ = conn.Close()
		if open.Load() != 0 {
			t.Fatalf("reused=%v: socket did not close on transport Close (open=%d)", reused, open.Load())
		}
	}
}

func TestManagedHTTPSocketDetachesOnTLSHandshakeCompletion(t *testing.T) {
	for _, tc := range []struct {
		name string
		ver  uint16
	}{
		{name: "tls13", ver: tls.VersionTLS13},
		{name: "tls12", ver: tls.VersionTLS12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srvCfg, cliCfg := testSelfSignedTLSConfig(t, "entry.test", nil)
			srvCfg.MinVersion, srvCfg.MaxVersion = tc.ver, tc.ver
			cliCfg.MinVersion, cliCfg.MaxVersion = tc.ver, tc.ver
			ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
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
					go func(c net.Conn) {
						defer c.Close()
						_ = c.(*tls.Conn).Handshake()
						_, _ = io.Copy(io.Discard, c)
					}(c)
				}
			}()

			var open atomic.Int32
			marker, release := registerManagedSocket(func(ctx context.Context, network, _ string) (net.Conn, error) {
				raw, err := (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
				if err != nil {
					return nil, err
				}
				open.Add(1)
				return &countingCloseConn{Conn: raw, onClose: func() { open.Add(-1) }}, nil
			}, socketPolicy{requireHTTPGotConn: true})
			defer release()

			opts := &internet.SocketConfig{Interface: marker}
			// Successful handshake detaches even before GotConn.
			ctxOK, trackerOK := attachManagedError(t.Context())
			conn, err := (&managedSystemDialer{}).Dial(ctxOK, nil, xrayNet.TCPDestination(xrayNet.ParseAddress("entry.test"), 443), opts)
			if err != nil {
				t.Fatal(err)
			}
			tlsConn := tls.Client(conn, cliCfg.Clone())
			if err := tlsConn.HandshakeContext(ctxOK); err != nil {
				t.Fatalf("TLS handshake failed: %v", err)
			}
			trackerOK.SubmitError(errors.New("flow ended before GotConn"))
			trackerOK.finish()
			if open.Load() != 1 {
				t.Fatalf("completed %s handshake socket closed on flow finish: open=%d, want 1", tc.name, open.Load())
			}
			_ = tlsConn.Close()
			if open.Load() != 0 {
				t.Fatalf("socket stayed open after Close: open=%d", open.Load())
			}

			// Failed handshake stays tracked and closes immediately on SubmitError/finish.
			ctxBad, trackerBad := attachManagedError(t.Context())
			badConn, err := (&managedSystemDialer{}).Dial(ctxBad, nil, xrayNet.TCPDestination(xrayNet.ParseAddress("entry.test"), 443), opts)
			if err != nil {
				t.Fatal(err)
			}
			badCfg := cliCfg.Clone()
			badCfg.RootCAs = x509.NewCertPool() // untrusted
			if err := tls.Client(badConn, badCfg).HandshakeContext(ctxBad); err == nil {
				t.Fatal("expected untrusted handshake to fail")
			}
			trackerBad.SubmitError(errors.New("x509: certificate signed by unknown authority"))
			trackerBad.finish()
			if open.Load() != 0 {
				t.Fatalf("failed %s handshake leaked socket: open=%d, want 0", tc.name, open.Load())
			}
		})
	}
}

func TestManagedHTTPFakeConnDetachesOnlyMatchingUDPSocket(t *testing.T) {
	var uploadOpen, downloadOpen atomic.Int32
	uploadLocal := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41001}
	uploadRemote := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
	downloadLocal := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41002}
	downloadRemote := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 444}

	upMarker, upRelease := registerManagedSocket(func(context.Context, string, string) (net.Conn, error) {
		c, peer := net.Pipe()
		peer.Close()
		uploadOpen.Add(1)
		return fakeAddrConn{Conn: &countingCloseConn{Conn: c, onClose: func() { uploadOpen.Add(-1) }}, local: uploadLocal, remote: uploadRemote}, nil
	}, socketPolicy{requireHTTPGotConn: true})
	defer upRelease()

	dlMarker, dlRelease := registerManagedSocket(func(context.Context, string, string) (net.Conn, error) {
		c, peer := net.Pipe()
		peer.Close()
		downloadOpen.Add(1)
		return fakeAddrConn{Conn: &countingCloseConn{Conn: c, onClose: func() { downloadOpen.Add(-1) }}, local: downloadLocal, remote: downloadRemote}, nil
	}, socketPolicy{requireHTTPGotConn: true})
	defer dlRelease()

	ctx, tracker := attachManagedError(t.Context())
	upConn, err := (&managedSystemDialer{}).Dial(ctx, nil, xrayNet.UDPDestination(xrayNet.ParseAddress("entry.test"), 443), &internet.SocketConfig{Interface: upMarker})
	if err != nil {
		t.Fatal(err)
	}
	defer upConn.Close()
	if _, err := (&managedSystemDialer{}).Dial(ctx, nil, xrayNet.UDPDestination(xrayNet.ParseAddress("dl.test"), 444), &internet.SocketConfig{Interface: dlMarker}); err != nil {
		t.Fatal(err)
	}

	// Simulate quic-go http3 fakeConn GotConn for the upload socket only (not unwrapping to *socketConn).
	httptrace.ContextClientTrace(ctx).GotConn(httptrace.GotConnInfo{
		Conn:   fakeAddrConn{local: uploadLocal, remote: uploadRemote},
		Reused: false,
	})
	tracker.SubmitError(errors.New("download DialEarly failed"))
	tracker.finish()
	if uploadOpen.Load() != 1 {
		t.Fatalf("upload QUIC socket closed after fakeConn GotConn: open=%d, want 1", uploadOpen.Load())
	}
	if downloadOpen.Load() != 0 {
		t.Fatalf("download QUIC socket leaked after upload fakeConn GotConn: open=%d, want 0", downloadOpen.Load())
	}
}

func TestManagedHTTPTransportSharedH2AndEarlyCancelH1H2(t *testing.T) {
	t.Run("h2_cold_concurrent_other_flow_gets_reused_false", func(t *testing.T) {
		srvCfg, cliCfg := testSelfSignedTLSConfig(t, "entry.test", []string{"h2"})
		ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		var dialOwner atomic.Value
		dialOwner.Store("")
		releaseOther := make(chan struct{})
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
		}, socketPolicy{requireHTTPGotConn: true})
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

		startFlow := func(name string) (chan error, chan *managedError) {
			errCh := make(chan error, 1)
			trCh := make(chan *managedError, 1)
			go func() {
				ctx := context.WithValue(t.Context(), flowNameKey{}, name)
				ctx, tracker := attachManagedError(ctx)
				trCh <- tracker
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
			return errCh, trCh
		}

		errA, _ := startFlow("A")
		time.Sleep(5 * time.Millisecond)
		errB, _ := startFlow("B")
		_ = releaseOther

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
		}, socketPolicy{requireHTTPGotConn: true})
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
		}, socketPolicy{requireHTTPGotConn: true})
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
		}, socketPolicy{requireHTTPGotConn: true})
		defer release()

		tr := &http2.Transport{
			DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
				c, err := (&managedSystemDialer{}).Dial(ctx, nil, xrayNet.TCPDestination(xrayNet.ParseAddress("entry.test"), 443), &internet.SocketConfig{Interface: marker})
				if err != nil {
					return nil, err
				}
				// TCP socket is already tracked on flow A; pause before TLS handshake completes while A cancels.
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
