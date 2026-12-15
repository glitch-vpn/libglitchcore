//go:build !no_xray

package pinger

import (
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// XHTTP keeps its HTTP client in a process-wide map. A probe that has
// returned must not leave that client dialing, or holding the server open.
func TestProbeClosesAHeldXHTTPConnection(t *testing.T) {
	dials, closed, port := acceptAndHold(t)
	link := fmt.Sprintf("vless://b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:%d?security=tls&type=xhttp&path=/x", port)
	results := Measure(Request{
		Engine:    "xray",
		Links:     []string{link},
		ProbeURL:  "http://127.0.0.1:1/",
		TimeoutMs: 1000,
	})
	if len(results) != 1 || results[0].Engine != "xray" {
		t.Fatalf("probe = %+v", results)
	}
	if dials.Load() == 0 {
		t.Fatal("the probe never dialed")
	}
	time.Sleep(4 * time.Second)
	if open := dials.Load() - closed.Load(); open != 0 {
		t.Fatalf("%d xhttp connections still open after the probe", open)
	}
	if extra := dialsDuring(dials, 0, 3*time.Second); extra != 0 {
		t.Fatalf("dialed %d more times after the held connections closed", extra)
	}
}

func TestProbeStopsDialingAHeldXHTTPQUICServer(t *testing.T) {
	packets, port := countUDP(t)
	link := fmt.Sprintf("vless://b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:%d?security=tls&type=xhttp&alpn=h3&path=/x", port)
	results := Measure(Request{
		Engine:    "xray",
		Links:     []string{link},
		ProbeURL:  "http://127.0.0.1:1/",
		TimeoutMs: 1000,
	})
	if len(results) != 1 || results[0].Engine != "xray" {
		t.Fatalf("probe = %+v", results)
	}
	if packets.Load() == 0 {
		t.Fatal("the probe never sent a QUIC packet")
	}
	// A black-holed QUIC dial keeps sending for several seconds after the probe
	// has returned. Past the close, it must be quiet.
	if extra := dialsDuring(packets, 500*time.Millisecond, 2*time.Second); extra != 0 {
		t.Fatalf("sent %d more QUIC packets after the probe", extra)
	}
}

func countUDP(t *testing.T) (*atomic.Int32, int) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	var packets atomic.Int32
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
			packets.Add(1)
		}
	}()
	return &packets, pc.LocalAddr().(*net.UDPAddr).Port
}
