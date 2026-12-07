//go:build !no_mihomo

package linkcheck

import (
	"bytes"
	"fmt"
	"runtime"
	"testing"
)

func TestAnyTLSChecksLeaveNoIdleWorkers(t *testing.T) {
	const n = 64
	links := make([]string, n)
	for i := range links {
		links[i] = fmt.Sprintf("anytls://fixture-password@hop%d.example:443?fp=firefox", i)
	}
	before := anyTLSIdleWorkers()
	result := Check(Request{Links: links, Fingerprint: "chrome"})
	if len(result.Results) != n {
		t.Fatalf("got %d results for %d links", len(result.Results), n)
	}
	for i, r := range result.Results {
		if !r.Mihomo.Carried || !r.Mihomo.LaterHop {
			t.Fatalf("link %d: %+v", i, r.Mihomo)
		}
	}
	if after := anyTLSIdleWorkers(); after > before {
		t.Fatalf("AnyTLS idle workers: %d before the check, %d after", before, after)
	}
}

func anyTLSIdleWorkers() int {
	// Match the creator line, including workers that have not been scheduled yet.
	for size := 4096; ; size *= 2 {
		stacks := make([]byte, size)
		if n := runtime.Stack(stacks, true); n < len(stacks) {
			return bytes.Count(stacks[:n], []byte("created by github.com/metacubex/mihomo/transport/anytls/util.StartRoutine"))
		}
	}
}
