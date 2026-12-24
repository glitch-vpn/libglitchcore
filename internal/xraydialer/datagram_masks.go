//go:build !no_xray

package xraydialer

import (
	"context"
	"net"

	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"github.com/xtls/xray-core/transport/internet/stat"
	_ "github.com/xtls/xray-core/transport/internet/udp"
)

func init() {
	transportDialers["udp"] = boundMasked(transportDialers["udp"])
}

// boundMasked drops a datagram too long for Xray's masks, which build theirs in
// a buffer of 8 KiB and panic past it. No server's mask reads a longer one.
func boundMasked(dial transportDialer) transportDialer {
	return func(ctx context.Context, dest xrayNet.Destination, stream *internet.MemoryStreamConfig) (stat.Connection, error) {
		conn, err := dial(ctx, dest, stream)
		if err != nil || stream == nil || stream.FinalMask == nil {
			return conn, err
		}
		if wrapper, ok := conn.(*xrayNet.PacketConnWrapper); ok {
			wrapper.PacketConn = boundedDatagrams{wrapper.PacketConn}
		}
		return conn, nil
	}
}

type boundedDatagrams struct{ net.PacketConn }

func (c boundedDatagrams) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) > finalmask.UDPSize {
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, addr)
}
