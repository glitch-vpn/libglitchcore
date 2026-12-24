//go:build !no_mihomo

package mihomoconfig

import (
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
)

// Check before weak decoding narrows numbers. Some values size buffers or
// worker pools in constructors, others only on the first dial.
var documentLimits = map[string]int{
	"alterid": 4096, "max-early-data": 1 << 20, "max-connections": 256, "max-streams": 65535, "min-streams": 65535,
	"ping-interval": 86400, "min-idle-session": 256, "idle-session-timeout": 86400, "idle-session-check-interval": 86400,
	"recv-window": 256 << 20, "recv-window-conn": 256 << 20, "max-stream-receive-window": 256 << 20, "initial-stream-receive-window": 256 << 20,
	"max-connection-receive-window": 256 << 20, "initial-connection-receive-window": 256 << 20,
	"max-open-streams": 65535, "max-datagram-frame-size": 65535, "max-udp-relay-packet-size": 65535,
	"heartbeat-interval": 86400000, "request-timeout": 86400000, "handshake-timeout": 86400, "cwnd": 65535,
	"udp-mtu": 65535, "obfs-min-packet-size": 65535, "obfs-max-packet-size": 65535,
	"udp-over-stream-version": 255, "udp-over-tcp-version": 255,
	"h2-pool-size": 64, "max-simultaneous-write-connection": 64, "packet-writing-buffer": 1 << 20,
	"max-request-size": 16 << 20, "max-write-size": 16 << 20, "polling-interval-initial": 86400000, "max-write-delay": 86400000, "max-write-duration-ms": 86400000,
	"tti": 1000, "mtu": 1500, "uplink-capacity": 4095, "downlink-capacity": 4095, "write-buffer": 16 << 20, "read-buffer": 16 << 20,
	"h-keep-alive-period": 86400,
}

var documentRanges = map[string]int{
	"session-length": 1024, "x-padding-bytes": 64 << 10, "uplink-chunk-size": 1 << 20,
	"sc-max-each-post-bytes": 16 << 20, "sc-min-posts-interval-ms": 86400000,
	"max-concurrency": 65535, "max-connections": 256, "c-max-reuse-times": 1 << 30,
	"h-max-request-times": 1 << 30, "h-max-reusable-secs": 1 << 30, "hop-interval": 1 << 30,
}

func boundDocumentOptions(p map[string]any, parent string) error {
	if parent == "headers" || parent == "ws-headers" {
		return nil
	}
	for k, value := range p {
		if limit, ok := documentRanges[k]; ok && (k != "max-connections" || parent == "reuse-settings") {
			minValue := 0
			if k == "sc-max-each-post-bytes" || k == "sc-min-posts-interval-ms" || k == "session-length" {
				minValue = 1
			}
			if _, ok := xhttpRangeWithin(textOption(value), minValue, limit); !ok {
				return linkverdict.New(linkverdict.Invalid, "invalid mihomo "+k)
			}
			continue
		}
		if limit, ok := documentLimits[k]; ok {
			n, valid := documentInt(value)
			if !valid || n > limit || n != 0 && (k == "mtu" && n < 576 || k == "max-datagram-frame-size" && n < 256 || k == "udp-mtu" && n < 256) {
				return linkverdict.New(linkverdict.Invalid, "invalid mihomo "+k)
			}
		}
	}
	if parent == "mkcp-opts" || parent == "kcp" {
		switch strings.ToLower(textOption(p["header"])) {
		case "", "none", "noop", "srtp", "utp", "wechat-video", "wechat", "dtls", "wireguard":
		default:
			return unsupportedOption("mkcp header")
		}
	}
	return nil
}
