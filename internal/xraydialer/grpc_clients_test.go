//go:build !no_xray

package xraydialer

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/instance"
)

// A gRPC dial has to show up in the linked map. A renamed xray symbol still
// links and leaves that map empty, so vet and the build do not catch it.
func TestLinkedMapSeesAGRPCDial(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	link := fmt.Sprintf("vless://b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:%d?security=none&type=grpc&serviceName=svc", port)
	res, err := xrayconfig.BuildProbeConfig(t.Context(), link)
	if err != nil {
		t.Fatal(err)
	}
	built, err := xrayconfig.BuildCoreConfig(res.Config, res.OutboundTags, "")
	if err != nil {
		t.Fatal(err)
	}
	instance.StripLogApp(built)
	inst, err := NewProbe(built)
	if err != nil {
		t.Fatal(err)
	}
	defer Close(inst)
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		conn, _ := DialTCP(ctx, inst, "", "127.0.0.1:9")
		if conn != nil {
			_ = conn.Close()
		}
	}()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		globalDialerAccess.Lock()
		n := len(globalDialerMap)
		globalDialerAccess.Unlock()
		if n > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("a gRPC dial left the linked map empty")
}
