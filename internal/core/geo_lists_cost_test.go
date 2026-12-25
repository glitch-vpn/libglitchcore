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

// TestGeoListsCost measures what reading the lists takes of a start, and what
// reading them beside a running session takes, over the geo files of the folder
// GLITCH_GEO_DIR and the tiers GLITCH_GEO_TIERS. Built with go test -c it runs on
// a device:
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
	for engine, reads := range map[string]struct{ start, beside readGeoList }{
		"xray":   {readXrayGeoList, xrayEngine{}.readGeoListBeside},
		"mihomo": {loadMihomoGeoList, mihomoEngine{}.readGeoListBeside},
	} {
		t.Run(engine, func(t *testing.T) {
			started := time.Now()
			s, leftOut := startOverGeo(t, engine, dir, tiers)
			t.Logf("the whole start %v, left out %v", time.Since(started), leftOut)
			for name, read := range map[string]readGeoList{"at the start": reads.start, "beside": reads.beside} {
				debug.FreeOSMemory()
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				lists := 0
				began := time.Now()
				s.opts.routing.WithoutGeoLists(func(kind routing.MatchKind, value string) bool {
					lists++
					if err := read(kind, value); err != nil {
						t.Errorf("%s: %v", routing.GeoListName(kind, value), err)
					}
					return true
				})
				took := time.Since(began)
				runtime.ReadMemStats(&after)
				t.Logf("%d lists read %s in %v: on a heap of %d KiB, %d KiB more held from the system, %d KiB allocated in all",
					lists, name, took, before.HeapAlloc>>10, (int64(after.HeapInuse+after.HeapIdle-after.HeapReleased)-int64(before.HeapInuse+before.HeapIdle-before.HeapReleased))>>10, (after.TotalAlloc-before.TotalAlloc)>>10)
			}
		})
	}
}
