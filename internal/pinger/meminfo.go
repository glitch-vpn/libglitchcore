package pinger

import (
	"strconv"
	"strings"
)

func parseMemAvailable(meminfo string) (uint64, bool) {
	return parseMemKB(meminfo, "MemAvailable:")
}

func parseMemTotal(meminfo string) (uint64, bool) {
	return parseMemKB(meminfo, "MemTotal:")
}

func parseMemKB(meminfo, prefix string) (uint64, bool) {
	for line := range strings.Lines(meminfo) {
		value, found := strings.CutPrefix(line, prefix)
		if !found {
			continue
		}
		fields := strings.Fields(value)
		if len(fields) != 2 || fields[1] != "kB" {
			break
		}
		kb, err := strconv.ParseUint(fields[0], 10, 54)
		if err == nil {
			return kb * 1024, true
		}
		break
	}
	return 0, false
}
