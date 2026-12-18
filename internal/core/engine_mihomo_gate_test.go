//go:build !no_mihomo

package core

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

// suspendedTunnel takes a config as its first flow is already past the gate, and
// drops it as mihomo does; a flow after that is answered.
type suspendedTunnel struct {
	C.Tunnel
	entered atomic.Int32
	opened  chan struct{}
}

func (s *suspendedTunnel) refuses() bool {
	if s.entered.Add(1) > 1 {
		return false
	}
	mihomoGate.shut()
	time.AfterFunc(50*time.Millisecond, func() { close(s.opened); mihomoGate.open() })
	return true
}

func (s *suspendedTunnel) HandleTCPConn(conn net.Conn, _ *C.Metadata) {
	defer conn.Close()
	if !s.refuses() {
		_, _ = conn.Write([]byte("taken"))
	}
}

func (s *suspendedTunnel) HandleUDPPacket(packet C.UDPPacket, _ *C.Metadata) {
	if !s.refuses() {
		_, _ = packet.WriteBack(packet.Data(), nil)
	}
	packet.Drop()
}

func (s *suspendedTunnel) requireHeld(t *testing.T) {
	t.Helper()
	select {
	case <-s.opened:
	default:
		t.Error("the flow was taken in while the gate was shut")
	}
	if entered := s.entered.Load(); entered != 2 {
		t.Errorf("the flow entered %d times, want 2", entered)
	}
}

// A connection let through just before mihomo takes a config is dropped behind
// the gate before anything read it. It enters again once the config is in.
func TestMihomoDoor_TakesInAgainAConnectionASuspendedTunnelDropped(t *testing.T) {
	inside := &suspendedTunnel{opened: make(chan struct{})}
	app, engine := net.Pipe()
	defer app.Close()
	go mihomoDoor{Tunnel: inside}.HandleTCPConn(engine, &C.Metadata{})
	answer := make([]byte, 5)
	_ = app.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := app.Read(answer); err != nil || string(answer[:n]) != "taken" {
		t.Fatalf("the app read %q, %v", answer[:n], err)
	}
	inside.requireHeld(t)
}

// One that a rule or its own end closed unread, with no config in between, stays
// closed.
func TestMihomoDoor_LeavesAConnectionClosedThatNoConfigDropped(t *testing.T) {
	app, engine := net.Pipe()
	defer app.Close()
	closing := &closingTunnel{}
	go mihomoDoor{Tunnel: closing}.HandleTCPConn(engine, &C.Metadata{})
	_ = app.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := app.Read(make([]byte, 1)); err == nil {
		t.Fatal("the closed connection carries data")
	}
	if entered := closing.entered.Load(); entered != 1 {
		t.Errorf("the connection entered %d times, want 1", entered)
	}
}

type closingTunnel struct {
	C.Tunnel
	entered atomic.Int32
}

func (c *closingTunnel) HandleTCPConn(conn net.Conn, _ *C.Metadata) {
	c.entered.Add(1)
	_ = conn.Close()
}

func TestMihomoDoor_TakesInAgainADatagramASuspendedTunnelDropped(t *testing.T) {
	inside := &suspendedTunnel{opened: make(chan struct{})}
	packet := &recordedPacket{answered: make(chan string, 1), dropped: make(chan struct{}, 2)}
	mihomoDoor{Tunnel: inside}.HandleUDPPacket(packet, &C.Metadata{})
	select {
	case answer := <-packet.answered:
		if answer != "datagram" {
			t.Fatalf("answered %q", answer)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the datagram was lost")
	}
	inside.requireHeld(t)
	<-packet.dropped
	if len(packet.dropped) != 0 {
		t.Error("the datagram's buffer was given back twice")
	}
}

type recordedPacket struct {
	answered chan string
	dropped  chan struct{}
}

func (*recordedPacket) Data() []byte        { return []byte("datagram") }
func (*recordedPacket) LocalAddr() net.Addr { return &net.UDPAddr{} }
func (p *recordedPacket) Drop()             { p.dropped <- struct{}{} }
func (p *recordedPacket) WriteBack(b []byte, _ net.Addr) (int, error) {
	p.answered <- string(b)
	return len(b), nil
}

func TestFlowGate_HoldsDatagramsUpToItsBound(t *testing.T) {
	var gate flowGate
	gate.shut()
	delivered, held := 0, 0
	for range heldDatagrams + 5 {
		if gate.pass(func() { delivered++ }) {
			held++
		}
	}
	if delivered != 0 || held != heldDatagrams {
		t.Fatalf("shut, the gate delivered %d and held %d", delivered, held)
	}
	gate.open()
	if !gate.pass(func() { delivered++ }) || delivered != heldDatagrams+1 {
		t.Fatalf("open, the gate delivered %d", delivered)
	}
}
