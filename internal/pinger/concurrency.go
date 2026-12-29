package pinger

const mib = 1 << 20

var readPhysicalMemory = physicalMemoryBytes

// ChecksAtOnce is how many of so many servers to ask at one time, by the memory
// that is free.
func ChecksAtOnce(servers int) int { return pingConcurrency(0, servers) }

func pingConcurrency(requested, links int) int {
	if requested > 0 {
		return requested
	}
	available, total, okAvailable, okTotal := readPhysicalMemory()
	if !okAvailable {
		return min(64, links)
	}
	budget := available / 4
	if okTotal {
		budget = min(budget, total/5)
	}
	return min(int(max(8, min(256, budget/mib))), links)
}
