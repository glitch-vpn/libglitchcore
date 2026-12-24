package hysterialink

import (
	"strings"
	"testing"
)

func TestPortRanges(t *testing.T) {
	for list, want := range map[string]string{
		"20000-50000":                    "20000-50000",
		"20000:50000":                    "20000-50000",
		"50000-20000":                    "20000-50000",
		" 443, 20000 - 50000 ,":          "443,20000-50000",
		"443/8443":                       "443,8443",
		"1-10,5-20,21,30":                "1-21,30",
		strings.Repeat("1-65535,", 28):   "1-65535",
		"":                               "",
		",":                              "",
		"0":                              "",
		"1-65536":                        "",
		"-5":                             "",
		"443,private":                    "",
		"99999999999999999999":           "",
		strings.Repeat("1,3,5,7,9,", 10): "1,3,5,7,9",
		"2,4,6,8,10,12,14,16,18,20,22,24,26,28,30,32,34,36,38,40,42,44,46,48,50,52,54,56,58,60": "2,4,6,8,10,12,14,16,18,20,22,24,26,28,30,32,34,36,38,40,42,44,46,48,50,52,54,56",
	} {
		if got := portRanges(list); got != want {
			t.Errorf("%q: got %q", list, got)
		}
	}
}

func TestBitsPerSecond(t *testing.T) {
	for rate, want := range map[string]uint64{
		"100": 100e6, "12.5": 12.5e6, "100 mbps": 100e6, "100 Mbps": 100e6, "100 MBps": 100e6, "100mb": 100e6, "100m": 100e6,
		"1g": 1e9, "0.5 gbps": 5e8, "1 Gbit/s": 1e9, "1000 kbps": 1e6, "1000000 bps": 1e6, "1 tbps": 1e12,
		"": 0, "0": 0, "0 mbps": 0, "1 kbps": 0, "-5": 0, "fast": 0, "1.2.3m": 0, "5 parsecs": 0,
		"99999999999999999999": 0, "99999999999999 Tbps": 0,
	} {
		if got := bitsPerSecond(rate, 1e6); got != want {
			t.Errorf("%q: got %d", rate, got)
		}
	}
}

func TestHopSeconds(t *testing.T) {
	for interval, want := range map[string][2]int{
		"30": {30, 30}, "30s": {30, 30}, "1m": {60, 60}, "30000ms": {30, 30}, "5-10": {5, 10}, "10s - 5s": {5, 10}, "0.5": {1, 1},
		"": {}, "0": {}, "-5": {}, "private": {}, "5-": {}, "18446744073709551615": {}, "9999h": {}, "inf": {}, "nan": {},
	} {
		if low, high := hopSeconds(interval); [2]int{low, high} != want {
			t.Errorf("%q: got %d-%d", interval, low, high)
		}
	}
}

func TestPacketSizes(t *testing.T) {
	for sizes, want := range map[string][2]int{
		"600-1100": {600, 1100}, "1100-600": {600, 1100}, "720": {720, 720}, "-": {512, 1200}, "1300-": {1300, 1300}, "-400": {400, 400},
		"private": {512, 1200}, "1-4096": {512, 1200}, "1500-1500": {1500, 1500},
	} {
		if low, high := packetSizes(sizes); [2]int{low, high} != want {
			t.Errorf("%q: got %d-%d", sizes, low, high)
		}
	}
}

func TestWindow(t *testing.T) {
	for size, want := range map[scalar]uint64{"8388608": 8388608, "0": 0, "1": 0, "-1": 0, "": 0, "4611686018427387904": maxWindow} {
		if got := window(size); got != want {
			t.Errorf("%q: got %d", size, got)
		}
	}
}
