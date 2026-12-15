package pinger

import "testing"

func TestPingConcurrency(t *testing.T) {
	original := readAvailableMemory
	t.Cleanup(func() { readAvailableMemory = original })
	for _, tc := range []struct {
		name      string
		available uint64
		known     bool
		requested int
		links     int
		want      int
	}{
		{name: "large", available: 16 * 1024 * mib, known: true, links: 4000, want: 256},
		{name: "small", available: 4 * mib, known: true, links: 4000, want: 8},
		{name: "quarter", available: 452*mib + mib/2, known: true, links: 4000, want: 113},
		{name: "unknown OS", links: 4000, want: 64},
		{name: "few links", available: 4 * mib, known: true, links: 3, want: 3},
		{name: "few links on unknown OS", links: 3, want: 3},
		{name: "empty"},
		{name: "explicit", requested: 300, links: 4, want: 300},
	} {
		t.Run(tc.name, func(t *testing.T) {
			readAvailableMemory = func() (uint64, bool) {
				if tc.requested > 0 {
					t.Fatal("explicit concurrency must bypass the memory reading")
				}
				return tc.available, tc.known
			}
			if got := pingConcurrency(tc.requested, tc.links); got != tc.want {
				t.Errorf("concurrency = %d, want %d", got, tc.want)
			}
		})
	}
}
