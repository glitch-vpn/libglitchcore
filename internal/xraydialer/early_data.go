//go:build !no_xray

package xraydialer

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	_ "unsafe" // for go:linkname

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/websocket"
)

const webSocketTransport = "websocket"

// The name is xray's: a rename still links and leaves the map empty.
// TestAWebSocketDialNamesItsRefusal is what fails.
//
//go:linkname transportDialers github.com/xtls/xray-core/transport/internet.transportDialerCache
var transportDialers map[string]func(context.Context, xnet.Destination, *internet.MemoryStreamConfig) (stat.Connection, error)

func init() {
	dial := transportDialers[webSocketTransport]
	if dial == nil {
		return
	}
	transportDialers[webSocketTransport] = func(ctx context.Context, dest xnet.Destination, settings *internet.MemoryStreamConfig) (stat.Connection, error) {
		conn, err := dial(ctx, dest, settings)
		config, ok := settings.ProtocolSettings.(*websocket.Config)
		if err != nil || !ok || config.Ed == 0 || flowTrackerFor(ctx) == nil {
			return conn, err
		}
		return &earlyDataConn{Conn: conn}, nil
	}
}

// earlyDataConn gives a read the reason its connection never opened. With
// early data xray dials a WebSocket in the first write, and a failed dial ends
// the read under way with a bare EOF of its own, often before the write has
// returned the refusal. The outbound reports whichever comes first.
type earlyDataConn struct {
	net.Conn
	mu      sync.Mutex
	dialed  chan struct{} // made by the first write, closed when it returns
	refusal error
}

func (c *earlyDataConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.dialed != nil {
		c.mu.Unlock()
		return c.Conn.Write(p)
	}
	dialed := make(chan struct{})
	c.dialed = dialed
	c.mu.Unlock()
	defer close(dialed)
	n, err := c.Conn.Write(p)
	c.refusal = err
	return n, err
}

func (c *earlyDataConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err == nil || errors.Is(err, io.EOF) {
		return n, err
	}
	c.mu.Lock()
	dialed := c.dialed
	c.mu.Unlock()
	if dialed == nil {
		return n, err
	}
	select {
	case <-dialed:
	default:
		// The first write also sends, and a peer that stopped reading would hold it.
		_ = c.Conn.Close()
		<-dialed
	}
	if c.refusal != nil {
		return n, c.refusal
	}
	return n, err
}
