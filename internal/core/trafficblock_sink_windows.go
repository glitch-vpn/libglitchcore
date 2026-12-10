//go:build !with_tun2socks

package core

import (
	"net/netip"

	tun "github.com/metacubex/sing-tun"
)

type windowsTrafficBlockAdapter struct{}

func (windowsTrafficBlockAdapter) openSink(routes []netip.Prefix) (trafficBlockSink, error) {
	return tun.OpenSink(trafficBlockSinkOptions(routes))
}

func trafficBlockSinkOptions(routes []netip.Prefix) tun.SinkOptions {
	return tun.SinkOptions{
		Name:         trafficBlockSinkName,
		TunnelType:   trafficBlockSinkName,
		Inet4Address: netip.MustParsePrefix("192.0.0.8/32"),
		Routes:       routes,
		Metric:       1, // The auto-routed tunnel uses 0.
	}
}

func (windowsTrafficBlockAdapter) openPermit() (func(), error) {
	return openTrafficBlockFramePermit()
}

func serviceTrafficBlockAdapterOS() trafficBlockAdapterOS { return windowsTrafficBlockAdapter{} }
