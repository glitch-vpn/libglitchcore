package core

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestLookupRetransmitting_StopsAtTheCallersDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	attempts := 0
	_, err := lookupRetransmitting(ctx, 10*time.Millisecond, func(ctx context.Context) ([]netip.Addr, error) {
		attempts++
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if err == nil {
		t.Fatal("lookup that never answers must fail at the deadline")
	}
	if attempts < 2 {
		t.Fatalf("attempts = %d, want the lookup asked again", attempts)
	}
}
