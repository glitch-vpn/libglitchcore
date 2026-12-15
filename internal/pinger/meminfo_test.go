package pinger

import "testing"

func TestParseMemAvailable(t *testing.T) {
	const otherFields = "MemTotal:       8192 kB\nMemFree:        1024 kB\n"
	for _, tc := range []struct {
		name string
		line string
		want uint64
		ok   bool
	}{
		{name: "present", line: "MemAvailable:  4096 kB\n", want: 4 * mib, ok: true},
		{name: "missing"},
		{name: "zero", line: "MemAvailable: 0 kB\n", ok: true},
		{name: "malformed", line: "MemAvailable: many kB\n"},
		{name: "wrong unit", line: "MemAvailable: 4096 B\n"},
		{name: "overflow", line: "MemAvailable: 18014398509481984 kB\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseMemAvailable(otherFields + tc.line)
			if got != tc.want || ok != tc.ok {
				t.Fatalf("available memory = %d, %t, want %d, %t", got, ok, tc.want, tc.ok)
			}
		})
	}
}
