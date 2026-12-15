package pinger

import "testing"

func TestPingConcurrency(t *testing.T) {
	original := readPhysicalMemory
	t.Cleanup(func() { readPhysicalMemory = original })
	for _, tc := range []struct {
		name       string
		available  uint64
		total      uint64
		known      bool
		totalKnown bool
		requested  int
		links      int
		want       int
	}{
		{name: "large", available: 16 * 1024 * mib, known: true, links: 4000, want: 256},
		{name: "small", available: 4 * mib, known: true, links: 4000, want: 8},
		{name: "quarter", available: 452*mib + mib/2, known: true, links: 4000, want: 113},
		{name: "unknown OS", links: 4000, want: 64},
		{name: "few links", available: 4 * mib, known: true, links: 3, want: 3},
		{name: "few links on unknown OS", links: 3, want: 3},
		{name: "empty"},
		{name: "explicit", requested: 300, links: 4, want: 300},
		{name: "total caps", available: 900 * mib, total: 1024 * mib, known: true, totalKnown: true, links: 4000, want: 204},
		{name: "available caps", available: 158 * mib, total: 1024 * mib, known: true, totalKnown: true, links: 4000, want: 39},
		{name: "desktop", available: 32 * 1024 * mib, total: 64 * 1024 * mib, known: true, totalKnown: true, links: 4000, want: 256},
		{name: "total only", total: 1024 * mib, totalKnown: true, links: 4000, want: 64},
		{name: "tiny total", available: 900 * mib, total: 20 * mib, known: true, totalKnown: true, links: 4000, want: 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			readPhysicalMemory = func() (uint64, uint64, bool, bool) {
				if tc.requested > 0 {
					t.Fatal("explicit concurrency must bypass the memory reading")
				}
				return tc.available, tc.total, tc.known, tc.totalKnown
			}
			if got := pingConcurrency(tc.requested, tc.links); got != tc.want {
				t.Errorf("concurrency = %d, want %d", got, tc.want)
			}
		})
	}
}
