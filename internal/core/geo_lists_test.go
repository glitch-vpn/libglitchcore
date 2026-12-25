//go:build !no_xray && !no_mihomo

package core

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	mihomoTunnel "github.com/metacubex/mihomo/tunnel"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	xrouting "github.com/xtls/xray-core/features/routing"
	rsession "github.com/xtls/xray-core/features/routing/session"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
)

func protoBytes(field protowire.Number, value []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, field, protowire.BytesType), value)
}

func protoNumber(field protowire.Number, value uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(nil, field, protowire.VarintType), value)
}

// geoFile is a geo file with one list for each code, of the entries as given.
func geoFile(lists map[string][][]byte) []byte {
	var file []byte
	for code, entries := range lists {
		list := protoBytes(1, []byte(strings.ToUpper(code)))
		for _, entry := range entries {
			list = append(list, protoBytes(2, entry)...)
		}
		file = append(file, protoBytes(1, list)...)
	}
	return file
}

const (
	siteKeyword = iota
	siteRegexp
	siteDomain
	siteFull
)

func geoSiteEntry(kind uint64, value string, attributes ...string) []byte {
	entry := append(protoNumber(1, kind), protoBytes(2, []byte(value))...)
	for _, attribute := range attributes {
		entry = append(entry, protoBytes(3, protoBytes(1, []byte(attribute)))...)
	}
	return entry
}

func geoAddressEntry(address []byte, bits uint64) []byte {
	return append(protoBytes(1, address), protoNumber(2, bits)...)
}

// brokenGeoFolder has a list of each kind that reads, and beside it in the same
// files one of each kind that some engine cannot read.
func brokenGeoFolder(t *testing.T) string {
	t.Helper()
	dir := mihomoSessionHome(t)
	good := geoSiteEntry(siteDomain, "good.example")
	writeGeoFile(t, dir, "geosite.dat", geoFile(map[string][][]byte{
		"good":       {good},
		"expression": {geoSiteEntry(siteDomain, "beside.example"), geoSiteEntry(siteRegexp, "(")},
		"dot":        {good, geoSiteEntry(siteDomain, "dot.example.")},
		"empty":      {good, geoSiteEntry(siteFull, "")},
		"text":       {good, geoSiteEntry(siteDomain, "\xff\xfe.example")},
		"zero":       {geoSiteEntry(siteDomain, "zero.example", "whole"), geoSiteEntry(siteDomain, "zero.example\x00")},
		"mixed":      {geoSiteEntry(siteDomain, "mixed.example", "whole"), geoSiteEntry(siteRegexp, "(")},
	}))
	writeGeoFile(t, dir, "geoip.dat", geoFile(map[string][][]byte{
		"good":    {geoAddressEntry([]byte{203, 0, 113, 0}, 24)},
		"address": {geoAddressEntry([]byte{68, 10, 84}, 24)},
		"cut":     {{0x0a, 0x7f, 1}},
	}))
	return dir
}

func writeGeoFile(t *testing.T, dir, name string, content []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil {
		t.Fatal(err)
	}
}

// leftOutOf is what the session's events say its rules lack, nil where they say
// nothing.
func leftOutOf(t *testing.T, raw string) []string {
	t.Helper()
	var event struct {
		LeftOut []string `json:"leftOut"`
	}
	if err := json.Unmarshal([]byte(raw), &event); err != nil {
		t.Fatal(err)
	}
	return event.LeftOut
}

// targetOf is where the running session's rules send a flow: "direct", "block"
// or "proxy".
func targetOf(t *testing.T, s *engineSession, host, address string) string {
	t.Helper()
	var target string
	switch run := s.run.(type) {
	case *mihomoRun:
		metadata := &C.Metadata{NetWork: C.TCP, Host: host, DstPort: 443}
		if address != "" {
			metadata.DstIP = netip.MustParseAddr(address)
		}
		for _, rule := range mihomoTunnel.Rules() {
			if ok, adapter := rule.Match(metadata, C.RuleMatchHelper{}); ok {
				target = adapter
				break
			}
		}
	case *xrayRun:
		named := host
		if named == "" {
			named = address
		}
		ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: xnet.TCPDestination(xnet.ParseAddress(named), 443)}})
		ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: xrayconfig.AppTrafficTag})
		route, err := run.inst.GetFeature(xrouting.RouterType()).(xrouting.Router).PickRoute(rsession.AsRoutingContext(ctx))
		if err == nil {
			target = route.GetOutboundTag()
		}
	}
	switch target = strings.ToLower(target); {
	case strings.HasPrefix(target, "direct"):
		return "direct"
	case strings.HasPrefix(target, "block"), strings.HasPrefix(target, "reject"):
		return "block"
	}
	return "proxy"
}

// startOverGeo starts a proxy session on the folder and returns what its
// snapshot says was left out.
func startOverGeo(t *testing.T, engine, dir, tiers string) (*engineSession, []string) {
	t.Helper()
	x := &CoreController{}
	t.Cleanup(x.closeCurrent)
	t.Cleanup(func() { applyGeoAssetsDir("") })
	snapshots := make(chan string, 1)
	failures := make(chan string, 1)
	setStatusSink(func(code int32, message string) {
		switch code {
		case SessionSnapshotEvent:
			snapshots <- message
		case EngineError:
			failures <- message
		}
	})
	t.Cleanup(func() { setStatusSink(nil) })
	request, _ := xrayProxyStart(t)
	request.Opts["geoAssetsDir"] = dir
	request.Opts["routingTiers"] = tiers
	if result := x.engineStart(engine, request); result != glitchCoreResultSuccess {
		t.Fatalf("start = %d", result)
	}
	select {
	case raw := <-snapshots:
		return x.current.Load(), leftOutOf(t, raw)
	case failure := <-failures:
		t.Fatalf("the start failed: %s", failure)
	case <-time.After(20 * time.Second):
		t.Fatal("the start did not end")
	}
	return nil, nil
}

func TestStart_LeavesOutTheGeoListsItsEngineCannotRead(t *testing.T) {
	const tiers = `[{"block":["geosite:text","geosite:expression","domain:blocked.example"],
		"direct":["geosite:good","geosite:dot","geosite:empty","geoip:good","geoip:address","geoip:cut","geoip:!cut","geosite:absent",
			"geosite:zero","geosite:zero@whole","geosite:mixed","geosite:mixed@whole"],
		"proxy":["geosite:text"]}]`
	for engine, want := range map[string][]string{
		"xray": {"geosite:text", "geosite:absent", "geosite:zero", "geoip:cut"},
		"mihomo": {
			"geosite:text", "geosite:expression", "geosite:dot", "geosite:empty", "geosite:absent",
			"geosite:mixed", "geoip:address", "geoip:cut",
		},
	} {
		t.Run(engine, func(t *testing.T) {
			if engine == "mihomo" {
				skipWhereMihomoRaces(t)
			}
			s, leftOut := startOverGeo(t, engine, brokenGeoFolder(t), tiers)
			slices.Sort(leftOut)
			slices.Sort(want)
			if !slices.Equal(leftOut, want) {
				t.Errorf("left out %v, want %v", leftOut, want)
			}
			beside := "block"
			if engine == "mihomo" {
				beside = "proxy"
			}
			for _, flow := range []struct{ host, address, target string }{
				{"www.good.example", "", "direct"},
				{"", "203.0.113.7", "direct"},
				{"zero.example", "", "direct"},
				{"mixed.example", "", "direct"},
				{"blocked.example", "", "block"},
				{"beside.example", "", beside},
				{"other.example", "", "proxy"},
			} {
				if got := targetOf(t, s, flow.host, flow.address); got != flow.target {
					t.Errorf("%s%s goes %s, want %s", flow.host, flow.address, got, flow.target)
				}
			}
		})
	}
}

func TestStart_SaysThatNoGeoListWasLeftOut(t *testing.T) {
	for _, engine := range []string{"xray", "mihomo"} {
		t.Run(engine, func(t *testing.T) {
			if engine == "mihomo" {
				skipWhereMihomoRaces(t)
			}
			_, leftOut := startOverGeo(t, engine, brokenGeoFolder(t), `[{"direct":["geosite:good","geoip:good"]}]`)
			if leftOut == nil || len(leftOut) != 0 {
				t.Errorf("left out %#v, want an empty list", leftOut)
			}
		})
	}
}

// Neither engine fetches a file of its own, and mihomo deletes none.
func TestStart_WithoutAReadableGeoFile(t *testing.T) {
	const tiers = `[{"direct":["geosite:good","geoip:good","domain:plain.example"]}]`
	for _, engine := range []string{"xray", "mihomo"} {
		for name, content := range map[string][]byte{"missing": nil, "not a geo file": []byte("<html>not found</html>")} {
			t.Run(engine+"/"+name, func(t *testing.T) {
				if engine == "mihomo" {
					skipWhereMihomoRaces(t)
				}
				dir := mihomoSessionHome(t)
				if content != nil {
					writeGeoFile(t, dir, "geosite.dat", content)
					writeGeoFile(t, dir, "geoip.dat", content)
				}
				s, leftOut := startOverGeo(t, engine, dir, tiers)
				if want := []string{"geosite:good", "geoip:good"}; !slices.Equal(leftOut, want) {
					t.Errorf("left out %v, want %v", leftOut, want)
				}
				if got := targetOf(t, s, "plain.example", ""); got != "direct" {
					t.Errorf("a rule with no list goes %s", got)
				}
				for _, file := range geoFilesOf(t, dir) {
					if held, _ := os.ReadFile(filepath.Join(dir, file)); string(held) != string(content) {
						t.Errorf("%s holds %d bytes", file, len(held))
					}
				}
				if got, want := len(geoFilesOf(t, dir)), len(content); (got == 2) != (want > 0) {
					t.Errorf("%d geo files are there", got)
				}
			})
		}
	}
}

func TestStart_WithoutItsGeoFolder(t *testing.T) {
	for _, engine := range []string{"xray", "mihomo"} {
		t.Run(engine, func(t *testing.T) {
			if engine == "mihomo" {
				skipWhereMihomoRaces(t)
			}
			_, leftOut := startOverGeo(t, engine, filepath.Join(mihomoSessionHome(t), "gone"), `[{"direct":["geosite:good"]}]`)
			if !slices.Equal(leftOut, []string{"geosite:good"}) {
				t.Errorf("left out %v", leftOut)
			}
		})
	}
}

func geoFilesOf(t *testing.T, dir string) (names []string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(strings.ToLower(entry.Name()), ".dat") {
			names = append(names, entry.Name())
		}
	}
	return names
}

// The local networks are no list of a file.
func TestMihomoStart_KeepsTheLocalNetworksWithNoFile(t *testing.T) {
	skipWhereMihomoRaces(t)
	s, leftOut := startOverGeo(t, "mihomo", mihomoSessionHome(t), `[{"direct":["geoip:lan"]}]`)
	if len(leftOut) != 0 {
		t.Errorf("left out %v", leftOut)
	}
	if got := targetOf(t, s, "", "192.168.1.1"); got != "direct" {
		t.Errorf("a local address goes %s", got)
	}
}
