package pinger

const mib = 1 << 20

var readAvailableMemory = availableMemoryBytes

func pingConcurrency(requested, links int) int {
	if requested > 0 {
		return requested
	}
	available, ok := readAvailableMemory()
	if !ok {
		return min(64, links)
	}
	return min(int(max(8, min(256, available/4/mib))), links)
}
