//go:build !no_xray

package xraydialer

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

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
	}, false)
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
	}, true)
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
