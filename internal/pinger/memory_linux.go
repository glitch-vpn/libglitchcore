package pinger

import "os"

func physicalMemoryBytes() (available, total uint64, okAvailable, okTotal bool) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0, false, false
	}
	text := string(data)
	available, okAvailable = parseMemAvailable(text)
	total, okTotal = parseMemTotal(text)
	return available, total, okAvailable, okTotal
}
