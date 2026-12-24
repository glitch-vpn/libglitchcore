//go:build !no_xray

package xraydialer

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/websocket"
)

// refusedDial ends the read before the write that dials returns, as xray's
// delayed WebSocket dial may.
type refusedDial struct {
	net.Conn
	refusal  error
	writing  chan struct{}
	readOver chan struct{}
}

func (c *refusedDial) Write([]byte) (int, error) {
	close(c.writing)
	<-c.readOver
	return 0, c.refusal
}

func (c *refusedDial) Read([]byte) (int, error) {
	<-c.writing
	defer close(c.readOver)
	return 0, io.ErrUnexpectedEOF
}

func (*refusedDial) Close() error { return nil }

func TestAReadNamesTheRefusalOfTheDialItWaitedFor(t *testing.T) {
	refusal := errors.New("x509: certificate is not trusted")
	conn := &earlyDataConn{Conn: &refusedDial{refusal: refusal, writing: make(chan struct{}), readOver: make(chan struct{})}}
	written := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("request"))
		written <- err
	}()
	if _, err := conn.Read(make([]byte, 1)); err != refusal {
		t.Fatalf("read = %v, want the refusal", err)
	}
	if err := <-written; err != refusal {
		t.Fatalf("write = %v, want the refusal", err)
	}
}

func TestAReadThatFailsFreesAStalledFirstWrite(t *testing.T) {
	near, far := net.Pipe()
	defer far.Close()
	conn := &earlyDataConn{Conn: near}
	written := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("request"))
		written <- err
	}()
	if _, err := io.ReadFull(far, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	_ = near.SetReadDeadline(time.Now())
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("the read did not fail")
	}
	if err := <-written; err == nil {
		t.Fatal("the stalled write succeeded")
	}
}

func TestAWebSocketDialNamesItsRefusal(t *testing.T) {
	ctx, tracker := attachManagedError(t.Context())
	defer tracker.finish()
	settings := func(earlyData uint32) *internet.MemoryStreamConfig {
		return &internet.MemoryStreamConfig{ProtocolName: webSocketTransport, ProtocolSettings: &websocket.Config{Ed: earlyData}}
	}
	dest := xnet.TCPDestination(xnet.LocalHostIP, 1)
	for name, tc := range map[string]struct {
		ctx     context.Context
		wrapped bool
	}{
		"own traffic":  {ctx, true},
		"user traffic": {t.Context(), false},
	} {
		conn, err := internet.Dial(tc.ctx, dest, settings(2048))
		if err != nil {
			t.Fatal(err)
		}
		if _, wrapped := conn.(*earlyDataConn); wrapped != tc.wrapped {
			t.Errorf("%s: wrapped = %v", name, wrapped)
		}
		conn.Close()
	}
}
