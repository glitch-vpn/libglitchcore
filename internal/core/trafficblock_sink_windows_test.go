//go:build !with_tun2socks

package core

import "testing"

func TestTrafficBlockSinkRoutePriority(t *testing.T) {
	sink := trafficBlockSinkOptions(parkedRoutes(true, false, nil))
	const tunnelMetric, physicalMetric = 0, 5
	if sink.Metric != tunnelMetric+1 {
		t.Errorf("sink metric = %d, want %d", sink.Metric, tunnelMetric+1)
	}
	for _, prefix := range sink.Routes {
		if prefix.Bits() <= 1 {
			t.Errorf("physical /1 can match or outrank sink route %s", prefix)
		}
		// At each sink prefix length, compare an equal physical route with
		// the lowest automatic interface metric and a route offset of zero.
		if sink.Metric >= physicalMetric {
			t.Errorf("physical route matching %s at metric %d can beat sink metric %d", prefix, physicalMetric, sink.Metric)
		}
	}
}
