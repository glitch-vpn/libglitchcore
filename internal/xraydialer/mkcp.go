//go:build !no_xray

package xraydialer

import (
	"context"
	"net"
	"runtime"
	"weak"

	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/kcp"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func init() {
	transportDialers[kcp.ProtocolName] = endWithSockets(transportDialers[kcp.ProtocolName])
}

// endWithSockets ends an mKCP connection when its instance's sockets close. It
// does not hear of that itself: its reader stops, and for half a minute it
// waits for the server and sends again what is in flight.
func endWithSockets(dial transportDialer) transportDialer {
	return func(ctx context.Context, dest xrayNet.Destination, stream *internet.MemoryStreamConfig) (stat.Connection, error) {
		entry, ok := instanceSocketDials.Load(stream.SocketSettings.GetInterface())
		if !ok {
			return dial(ctx, dest, stream)
		}
		dials := entry.(instanceSocketDial).sockets.currentDials()
		conn, err := dial(ctx, dest, stream)
		if err != nil {
			return nil, err
		}
		var inner net.Conn = conn
		if secured, ok := conn.(interface{ NetConn() net.Conn }); ok {
			inner = secured.NetConn()
		}
		session := inner.(*kcp.Connection)
		ref := weak.Make(session)
		stop := context.AfterFunc(dials, func() {
			if session := ref.Value(); session != nil {
				session.SetState(kcp.StateTerminated)
			}
		})
		runtime.AddCleanup(session, func(stop func() bool) { stop() }, stop)
		return conn, nil
	}
}

// lossyWrites calls a datagram the socket did not take sent. mKCP sends again
// what gets no answer, but on an error it first waits half a second for each
// packet, holding the lock its end needs.
type lossyWrites struct{ net.PacketConn }

func (c lossyWrites) WriteTo(p []byte, addr net.Addr) (int, error) {
	_, _ = c.PacketConn.WriteTo(p, addr)
	return len(p), nil
}
