//go:build !no_xray

package core

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
)

func managedMuxFeedback(ctx context.Context, handler *managedMuxHandler) error {
	var feedback xrayMuxErrorFeedback
	ctx, _ = muxFixtureOutbound(session.TrackedConnectionError(ctx, &feedback))
	handler.Dispatch(ctx, &transport.Link{})
	return feedback.err
}

func TestXrayManagedMuxPreservesIdentityThroughRetry(t *testing.T) {
	handler, _ := newManagedMuxFixture(t, func(context.Context, string, string) (net.Conn, error) {
		return nil, owntraffic.Identity
	})
	if err := managedMuxFeedback(t.Context(), handler); !errors.Is(err, owntraffic.Identity) {
		t.Fatalf("dispatch feedback = %v, want %v", err, owntraffic.Identity)
	}
}

func TestXrayManagedMuxReportsClosedPoolAsStale(t *testing.T) {
	handler, _ := newManagedMuxFixture(t, func(context.Context, string, string) (net.Conn, error) {
		t.Error("closed pool dialed a carrier")
		return nil, owntraffic.Unavailable
	})
	handler.tcp.close()
	if err := managedMuxFeedback(t.Context(), handler); !errors.Is(err, owntraffic.Stale) {
		t.Fatalf("dispatch feedback = %v, want %v", err, owntraffic.Stale)
	}
}

func TestXrayManagedMuxReportsPoolClosedDuringAdmission(t *testing.T) {
	dialing := make(chan struct{}, 1)
	handler, _ := newManagedMuxFixture(t, func(ctx context.Context, _, _ string) (net.Conn, error) {
		select {
		case dialing <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return nil, ctx.Err()
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- managedMuxFeedback(ctx, handler) }()
	select {
	case <-dialing:
	case <-ctx.Done():
		t.Fatal("carrier did not start dialing")
	}
	handler.tcp.close()
	select {
	case err := <-result:
		if !errors.Is(err, owntraffic.Stale) {
			t.Fatalf("dispatch feedback = %v, want %v", err, owntraffic.Stale)
		}
	case <-ctx.Done():
		t.Fatal("dispatch did not return after closing pool")
	}
}

func TestXrayManagedMuxClassifiesUntypedCarrierFailure(t *testing.T) {
	for _, tt := range []struct {
		message string
		want    owntraffic.Failure
	}{
		{message: "connection refused", want: owntraffic.Unavailable},
		{message: "x509: certificate signed by unknown authority", want: owntraffic.Identity},
	} {
		if got := muxCarrierFailure(errors.New(tt.message)); !errors.Is(got, tt.want) {
			t.Errorf("failure for %q = %v, want %v", tt.message, got, tt.want)
		}
	}
}
