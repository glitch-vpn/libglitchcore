//go:build windows && wfpblock && !service

package core

import (
	"context"
	"testing"

	"golang.org/x/sys/windows"
)

// The filters hold the two addresses asked and nothing else, and go with their
// session.
func TestWFPABlockIsKnownByItsRefusal(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated process")
	}
	if blockHoldsThisProcess(context.Background()) {
		t.Fatal("held with no filter")
	}
	lift, err := layDynamicFilters([]outsideTunnelFilter{
		{Name: "test IPv4", Layer: outsideTunnelConnect4, Conditions: []outsideTunnelCondition{{Field: "remoteAddr", Text: "192.0.2.1/32"}}},
		{Name: "test IPv6", Layer: outsideTunnelConnect6, Conditions: []outsideTunnelCondition{{Field: "remoteAddr", Text: "2001:db8::1/128"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	held := blockHoldsThisProcess(context.Background())
	lift()
	if !held {
		t.Error("the refusal was not seen")
	}
	if blockHoldsThisProcess(context.Background()) {
		t.Error("held after the filters went")
	}
}
