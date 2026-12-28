//go:build windows && wfpblock && !with_tun2socks

package core

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// A program reaches the service's relay on the loopback while the switch refuses
// it any other way out. The block holds the test's own port and one documentation
// network alone, so nothing else on the machine is held.
func TestWFPLoopbackPassesTheBlock(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated process")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("x"))
			conn.Close()
		}
	}()
	dial := func(address string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		conn, err := new(net.Dialer).DialContext(ctx, "tcp4", address)
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err = conn.Read(make([]byte, 1))
		return err
	}
	at := listener.Addr().String()
	_, port, _ := net.SplitHostPort(at)
	lay := func(permitted bool) (lift func()) {
		t.Helper()
		var filters []outsideTunnelFilter
		hold := func(filter outsideTunnelFilter, conditions ...outsideTunnelCondition) {
			filter.Conditions = conditions
			filters = append(filters, filter)
		}
		for _, filter := range outsideTunnelFilters(outsideTunnelSpec{}) {
			ports := map[string]string{outsideTunnelConnect4: "remotePort", outsideTunnelAccept4: "localPort"}[filter.Layer]
			switch {
			case ports == "":
			case filter.Name == "permit loopback" && permitted:
				filters = append(filters, filter)
			case filter.Name == "block all":
				hold(filter, outsideTunnelCondition{Field: "remoteAddr", Text: "192.0.2.0/24"})
				hold(filter, outsideTunnelCondition{Field: "remoteAddr", Text: "127.0.0.0/8"}, outsideTunnelCondition{Field: ports, Text: port})
			}
		}
		lift, err := layDynamicFilters(filters)
		if err != nil {
			t.Fatal(err)
		}
		return lift
	}
	lift := lay(false)
	err = dial(at)
	lift()
	if err == nil {
		t.Error("the block does not hold the loopback without its permit, so the check below shows nothing")
	}
	defer lay(true)()
	if err := dial(at); err != nil {
		t.Errorf("a loopback connection: %v", err)
	}
	if err := dial("192.0.2.1:443"); !errors.Is(err, windows.WSAEACCES) {
		t.Errorf("a connection out: %v, want it refused", err)
	}
}
