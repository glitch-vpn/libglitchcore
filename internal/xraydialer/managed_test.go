//go:build !no_xray

package xraydialer

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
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
	xrayProxy "github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	xrayTLS "github.com/xtls/xray-core/transport/internet/tls"
)

// Install the atomic-gated dialer once before any test goroutine starts,
// keeping managed sockets off by default so test toggles never race with
// xray's unsynchronised effectiveSystemDialer.
func init() { EnableManagedSockets()() }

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
	type ctxKey struct{}
	outerBase := context.WithValue(xrayCtx.ContextWithID(t.Context(), 42), ctxKey{}, "outer")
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
	if got := FlowValue(idOnlyOuter, ctxKey{}); got != "outer" {
		inner.finish()
		t.Fatalf("FlowValue(idOnlyOuter) = %v, want outer", got)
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
		disable := EnableManagedSockets()
		disable()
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
