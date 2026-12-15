package pinger

import "testing"

func TestParseMemTotal(t *testing.T) {
	const meminfo = "MemTotal:       1048576 kB\n" +
		"MemFree:         262144 kB\n" +
		"MemAvailable:    921600 kB\n" +
		"Buffers:          32768 kB\n"
	total, okTotal := parseMemTotal(meminfo)
	if total != 1024*mib || !okTotal {
		t.Fatalf("total memory = %d, %t, want %d, true", total, okTotal, 1024*mib)
	}
	available, okAvailable := parseMemAvailable(meminfo)
	if available != 900*mib || !okAvailable {
		t.Fatalf("available memory = %d, %t, want %d, true", available, okAvailable, 900*mib)
	}

	for _, tc := range []struct {
		name string
		text string
		want uint64
		ok   bool
	}{
		{name: "missing", text: "MemFree: 1024 kB\nMemAvailable: 4096 kB\n"},
		{name: "malformed", text: "MemTotal: plenty kB\n"},
		{name: "wrong unit", text: "MemTotal: 1048576 B\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseMemTotal(tc.text)
			if got != tc.want || ok != tc.ok {
				t.Fatalf("total memory = %d, %t, want %d, %t", got, ok, tc.want, tc.ok)
			}
		})
	}
}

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
