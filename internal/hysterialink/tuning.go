package hysterialink

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// mihomo reads no more in a list.
	maxPortRanges = 28
	maxHop        = 24 * time.Hour
	// Below it Xray takes a rate for a mistake.
	minBitsPerSecond = 8 * 65536
	maxBitsPerSecond = 1e15
	minWindow        = 16 << 10
	maxWindow        = 64 << 20

	defaultMinPacketSize, defaultMaxPacketSize = 512, 1200
	maxPacketSize                              = 2048
)

func known(name string, names ...string) string {
	if name = strings.ToLower(strings.TrimSpace(name)); slices.Contains(names, name) {
		return name
	}
	return ""
}

func packetSizes(s string) (low, high int) {
	lowText, highText, pair := strings.Cut(s, "-")
	low, _ = strconv.Atoi(strings.TrimSpace(lowText))
	high, _ = strconv.Atoi(strings.TrimSpace(highText))
	if !pair {
		high = low
	}
	if high == 0 {
		high = max(defaultMaxPacketSize, low)
	}
	if low == 0 {
		low = min(defaultMinPacketSize, high)
	}
	low, high = min(low, high), max(low, high)
	if low < 1 || high > maxPacketSize {
		return defaultMinPacketSize, defaultMaxPacketSize
	}
	return low, high
}

// portRanges reads "443,20000-50000" and the spellings clients take beside it.
// Overlapping ranges are joined, since mihomo keeps every port of every range.
func portRanges(list string) string {
	type portRange struct{ low, high int }
	var ranges []portRange
	for part := range strings.FieldsFuncSeq(list, func(r rune) bool { return r == ',' || r == '/' }) {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		lowText, highText, pair := strings.Cut(strings.ReplaceAll(part, ":", "-"), "-")
		if !pair {
			highText = lowText
		}
		low, lowErr := strconv.Atoi(strings.TrimSpace(lowText))
		high, highErr := strconv.Atoi(strings.TrimSpace(highText))
		if lowErr != nil || highErr != nil || min(low, high) < 1 || max(low, high) > 65535 {
			return ""
		}
		ranges = append(ranges, portRange{min(low, high), max(low, high)})
	}
	slices.SortFunc(ranges, func(a, b portRange) int { return a.low - b.low })
	var apart []portRange
	for _, r := range ranges {
		if n := len(apart); n > 0 && r.low <= apart[n-1].high+1 {
			apart[n-1].high = max(apart[n-1].high, r.high)
		} else {
			apart = append(apart, r)
		}
	}
	var out []string
	for _, r := range apart[:min(len(apart), maxPortRanges)] {
		text := strconv.Itoa(r.low)
		if r.high > r.low {
			text += "-" + strconv.Itoa(r.high)
		}
		out = append(out, text)
	}
	return strings.Join(out, ",")
}

// hopSeconds reads "30", "30s" and "10-20", zero for the engine's own interval.
func hopSeconds(s string) (low, high int) {
	lowText, highText, pair := strings.Cut(s, "-")
	if !pair {
		highText = lowText
	}
	low, high = seconds(lowText), seconds(highText)
	if low == 0 || high == 0 {
		return 0, 0
	}
	return min(low, high), max(low, high)
}

func seconds(s string) int {
	s = strings.TrimSpace(s)
	if _, err := strconv.ParseFloat(s, 64); err == nil {
		s += "s"
	}
	d, err := time.ParseDuration(strings.ToLower(s))
	if err != nil || d <= 0 || d > maxHop {
		return 0
	}
	return int((d + time.Second - 1) / time.Second)
}

// bitsPerSecond reads a rate as Hysteria and Xray do, in bits whatever the case
// of its unit. A bare number counts units of bare.
func bitsPerSecond(s string, bare float64) uint64 {
	s = strings.ToLower(strings.TrimSpace(s))
	end := strings.IndexFunc(s, func(r rune) bool { return (r < '0' || r > '9') && r != '.' })
	if end < 0 {
		end = len(s)
	}
	value, err := strconv.ParseFloat(s[:end], 64)
	if err != nil {
		return 0
	}
	switch strings.TrimSpace(s[end:]) {
	case "":
		value *= bare
	case "b", "bps":
	case "k", "kb", "kbps", "kbit", "kbit/s":
		value *= 1e3
	case "m", "mb", "mbps", "mbit", "mbit/s":
		value *= 1e6
	case "g", "gb", "gbps", "gbit", "gbit/s":
		value *= 1e9
	case "t", "tb", "tbps", "tbit", "tbit/s":
		value *= 1e12
	default:
		return 0
	}
	if value < minBitsPerSecond || value > maxBitsPerSecond {
		return 0
	}
	return uint64(value)
}

func window(s scalar) uint64 {
	n, err := strconv.ParseUint(string(s), 10, 64)
	if err != nil || n < minWindow {
		return 0
	}
	return min(n, maxWindow)
}
