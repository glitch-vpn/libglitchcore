//go:build !no_xray && !no_mihomo

package core

import (
	"cmp"
	"os"
	"runtime"
	"runtime/debug"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

// TestGeoListsCost measures what reading the lists takes of a start, over the
// geo files of the folder GLITCH_GEO_DIR and the tiers GLITCH_GEO_TIERS. Built
// with go test -c it runs on a device:
//
//	GLITCH_GEO_DIR=/data/local/tmp/geo ./core.test -test.v -test.run GeoListsCost/xray
//
// An engine of its own process each, or the second inherits the first's heap.
func TestGeoListsCost(t *testing.T) {
	dir := os.Getenv("GLITCH_GEO_DIR")
	if dir == "" {
		t.Skip("GLITCH_GEO_DIR names no folder")
	}
	tiers := cmp.Or(os.Getenv("GLITCH_GEO_TIERS"), `[{"direct":["geosite:cn","geoip:cn"],"proxy":["geosite:geolocation-!cn"]}]`)
	for engine, read := range map[string]readGeoList{"xray": readXrayGeoList, "mihomo": loadMihomoGeoList} {
		t.Run(engine, func(t *testing.T) {
			started := time.Now()
			s, leftOut := startOverGeo(t, engine, dir, tiers)
			start := time.Since(started)
			debug.FreeOSMemory()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			s.opts.routing.WithoutGeoLists(func(kind routing.MatchKind, value string) bool {
				began := time.Now()
				err := read(kind, value)
				t.Logf("%s: %v, %v", routing.GeoListName(kind, value), time.Since(began), err)
				return true
			})
			runtime.ReadMemStats(&after)
			t.Logf("start %v; the session's heap %d KiB, of the system %d KiB; reading once more grew it by %d KiB and allocated %d KiB; left out %v",
				start, before.HeapAlloc>>10, before.Sys>>10, (int64(after.Sys)-int64(before.Sys))>>10, (after.TotalAlloc-before.TotalAlloc)>>10, leftOut)
		})
	}
}
