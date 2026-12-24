package core

import (
	"cmp"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"testing"
)

func TestTrafficBlockFiltersPermitTheServiceAndNotTheServer(t *testing.T) {
	const sid = "S-1-5-80-1-2-3-4-5"
	const tun = uint64(0x1122334455667788)
	const hot = uint64(99)
	filters := outsideTunnelFilters(outsideTunnelSpec{
		ServiceSID:    sid,
		TunLUID:       tun,
		LocalNetworks: true,
		HotspotLUID:   hot,
	})
	if len(filters) == 0 || len(filters) > outsideTunnelFilterCap {
		t.Fatalf("filter count = %d", len(filters))
	}
	var sawService, sawTun, sawHotspotDHCP, sawHotspotDNS, sawBlock bool
	for _, filter := range filters {
		if filter.Hard && filter.Weight != outsideTunnelWeightService {
			t.Errorf("%s on %s is a hard permit at weight %d", filter.Name, filter.Layer, filter.Weight)
		}
		for _, condition := range filter.Conditions {
			if condition.Field == "app" {
				t.Errorf("%s matches an application id", filter.Name)
			}
			if condition.Text == "203.0.113.9" || condition.Text == "203.0.113.9/32" || condition.Text == "100.64.0.0/10" {
				t.Errorf("%s permits %s", filter.Name, condition.Text)
			}
		}
		switch filter.Name {
		case "permit service":
			sawService = true
			if filter.Weight != outsideTunnelWeightService || !filter.Permit || !filter.Hard {
				t.Errorf("service filter = %+v", filter)
			}
			if len(filter.Conditions) != 1 || !conditionText(filter, "user", sid) {
				t.Errorf("service conditions = %+v", filter.Conditions)
			}
		case "permit tunnel":
			sawTun = true
			if filter.Weight != outsideTunnelWeightTun || !conditionLUID(filter, tun) {
				t.Errorf("tunnel filter = %+v", filter)
			}
		case "permit hotspot dhcp":
			sawHotspotDHCP = true
			if filter.Weight != outsideTunnelWeightLAN || !conditionLUID(filter, hot) || !conditionText(filter, "localPort", "67") {
				t.Errorf("hotspot dhcp = %+v", filter)
			}
		case "permit hotspot dns":
			sawHotspotDNS = true
			if filter.Weight != outsideTunnelWeightLAN || !conditionLUID(filter, hot) || !conditionText(filter, "localPort", "53") {
				t.Errorf("hotspot dns = %+v", filter)
			}
		case "block all":
			sawBlock = true
			if filter.Weight != outsideTunnelWeightBlock || filter.Permit || len(filter.Conditions) != 0 {
				t.Errorf("block filter = %+v", filter)
			}
		}
	}
	if !sawService || !sawTun || !sawHotspotDHCP || !sawHotspotDNS || !sawBlock {
		t.Fatalf("service=%t tunnel=%t dhcp=%t dns=%t block=%t", sawService, sawTun, sawHotspotDHCP, sawHotspotDNS, sawBlock)
	}
	if !hasWeight(filters, outsideTunnelWeightLoopback) || !hasWeight(filters, outsideTunnelWeightDNS) || !hasWeight(filters, outsideTunnelWeightDHCP) {
		t.Fatal("loopback, dns or dhcp weight missing")
	}
	if weightOf(t, filters, "block dns") <= weightOf(t, filters, "permit lan") {
		t.Fatal("dns weight is not above lan weight")
	}
	for _, layer := range outsideTunnelLayers {
		if !hasLayer(filters, "block all", layer) || !hasLayer(filters, "permit service", layer) {
			t.Errorf("layer %s is missing a service permit or the block", layer)
		}
	}
	request := findNamed(t, filters, "permit dhcpv4 request")
	if !conditionText(request, "remoteAddr", "255.255.255.255/32") || !conditionText(request, "remoteAddr", "10.0.0.0/8") || !conditionText(request, "remoteAddr", "192.168.0.0/16") || !conditionText(request, "localPort", "68") || !conditionText(request, "remotePort", "67") {
		t.Fatal("dhcp request is not limited to the broadcast and the LAN")
	}
	response := findNamed(t, filters, "permit dhcpv4 response")
	if conditionText(response, "remoteAddr", "255.255.255.255/32") || conditionText(response, "remoteAddr", "10.0.0.0/8") || conditionText(response, "remoteAddr", "192.168.0.0/16") || conditionText(response, "remoteAddr", "100.64.0.0/10") {
		t.Fatal("dhcp response is limited to an address")
	}
	if !conditionText(response, "localPort", "68") || !conditionText(response, "remotePort", "67") || !conditionText(response, "protocol", "udp") {
		t.Fatal("dhcp response is not the reply to the client's UDP 68")
	}
	if !conditionText(findNamed(t, filters, "permit lan"), "remoteAddr", "10.0.0.0/8") {
		t.Fatal("lan permit does not name 10/8")
	}
}

func TestTrafficBlockFiltersOmitWhatTheSpecDoesNotAsk(t *testing.T) {
	filters := outsideTunnelFilters(outsideTunnelSpec{})
	for _, filter := range filters {
		switch filter.Name {
		case "permit service", "permit lan", "permit hotspot dhcp", "permit hotspot dns", "permit tunnel",
			"permit uplink frames", "permit hotspot frames":
			t.Errorf("unexpected %s", filter.Name)
		}
		for _, condition := range filter.Conditions {
			if condition.Field == "app" || condition.Field == "user" {
				t.Errorf("a permit without a service sid: %+v", condition)
			}
		}
	}
	if !hasWeight(filters, outsideTunnelWeightBlock) {
		t.Fatal("the block is missing")
	}
}

func TestTrafficBlockBootSetHasNoServiceTunnelOrHotspot(t *testing.T) {
	spec := outsideTunnelSpec{ServiceSID: "S-1-5-80-9", TunLUID: 7, LocalNetworks: true, HotspotLUID: 8}
	filters := outsideTunnelBootFilters(spec)
	if len(filters) == 0 || len(filters) > outsideTunnelFilterCap {
		t.Fatalf("boot filter count = %d", len(filters))
	}
	for _, filter := range filters {
		switch filter.Name {
		case "permit service", "permit tunnel", "permit hotspot dhcp", "permit hotspot dns",
			"permit hotspot frames":
			t.Errorf("boot set has %s", filter.Name)
		}
	}
	if !hasWeight(filters, outsideTunnelWeightLoopback) || !hasWeight(filters, outsideTunnelWeightDHCP) || !hasWeight(filters, outsideTunnelWeightDNS) || !hasWeight(filters, outsideTunnelWeightBlock) {
		t.Fatal("boot set is missing loopback, dhcp, the dns block or the block")
	}
	if !hasWeight(filters, outsideTunnelWeightLAN) {
		t.Fatal("boot set dropped LAN while local networks are on")
	}
	fake := blockFlow{layer: outsideTunnelConnect6, remote: "fc00:4000::4", proto: "tcp", rport: 443}
	if permit, by := blockDecide(filters, fake); permit {
		t.Fatalf("boot set permits a fake address by %s", by)
	}
	off := outsideTunnelBootFilters(outsideTunnelSpec{})
	if hasWeight(off, outsideTunnelWeightLAN) {
		t.Fatal("boot set permitted LAN with local networks off")
	}
	for _, filters := range [][]outsideTunnelFilter{off, outsideTunnelFilters(outsideTunnelSpec{})} {
		renewal := blockFlow{layer: outsideTunnelConnect4, remote: "203.0.113.5", proto: "udp", lport: 68, rport: 67}
		if permit, by := blockDecide(filters, renewal); permit {
			t.Fatalf("dhcp renewal of a public server permitted by %s", by)
		}
		broadcast := renewal
		broadcast.remote = "255.255.255.255"
		if permit, by := blockDecide(filters, broadcast); !permit {
			t.Fatalf("dhcp broadcast blocked by %s", by)
		}
		lan := renewal
		lan.remote = "192.168.1.1"
		if permit, by := blockDecide(filters, lan); !permit {
			t.Fatalf("dhcp renewal on the LAN blocked by %s", by)
		}
		answer := lan
		answer.layer = outsideTunnelAccept4
		if permit, by := blockDecide(filters, answer); !permit {
			t.Fatalf("dhcp answer from the LAN blocked by %s", by)
		}
		public := renewal
		public.layer = outsideTunnelAccept4
		if permit, by := blockDecide(filters, public); !permit {
			t.Fatalf("dhcp answer from a public server blocked by %s", by)
		}
		cgnat := public
		cgnat.remote = "100.64.1.1"
		if permit, by := blockDecide(filters, cgnat); !permit {
			t.Fatalf("dhcp answer from CGNAT blocked by %s", by)
		}
	}
}

func TestTrafficBlockDecidesTheFlowsThePlanNames(t *testing.T) {
	const tun, phys, hot = uint64(0x1111), uint64(0x2222), uint64(0x3333)
	full := outsideTunnelSpec{ServiceSID: "S-1-5-80-1", TunLUID: tun, LocalNetworks: true, HotspotLUID: hot}
	lanOff := full
	lanOff.LocalNetworks = false
	lanOff.HotspotLUID = 0
	cases := []struct {
		spec outsideTunnelSpec
		flow blockFlow
	}{
		{full, blockFlow{name: "app to the internet", layer: outsideTunnelConnect4, iface: phys, remote: "1.1.1.1", proto: "tcp", rport: 443, want: false}},
		{full, blockFlow{name: "dns to a lan resolver", layer: outsideTunnelConnect4, iface: phys, remote: "192.168.1.1", proto: "udp", rport: 53, want: false}},
		{full, blockFlow{name: "lan smb", layer: outsideTunnelConnect4, iface: phys, remote: "192.168.1.10", proto: "tcp", rport: 445, want: true}},
		{full, blockFlow{name: "cgnat", layer: outsideTunnelConnect4, iface: phys, remote: "100.64.1.1", proto: "tcp", rport: 443, want: false}},
		{full, blockFlow{name: "service dns", layer: outsideTunnelConnect4, service: true, iface: phys, remote: "1.1.1.1", proto: "udp", rport: 53, want: true}},
		{full, blockFlow{name: "tunnel dns", layer: outsideTunnelConnect4, iface: tun, remote: "1.1.1.1", proto: "udp", rport: 53, want: true}},
		{full, blockFlow{name: "tunnel connection to a site", layer: outsideTunnelConnect4, iface: tun, remote: "1.1.1.1", proto: "tcp", rport: 443, want: true}},
		{full, blockFlow{name: "tunnel connection whose next hop is outside", layer: outsideTunnelConnect4, iface: tun, nextHop: phys, remote: "1.1.1.1", proto: "tcp", rport: 443, want: false}},
		{full, blockFlow{name: "ipv6 tunnel connection whose next hop is outside", layer: outsideTunnelConnect6, iface: tun, nextHop: phys, remote: "2606:4700::1111", proto: "udp", rport: 443, want: false}},
		{full, blockFlow{name: "accepted tunnel connection whose next hop is outside", layer: outsideTunnelAccept4, iface: tun, nextHop: phys, remote: "1.1.1.1", proto: "tcp", lport: 443, want: false}},
		{full, blockFlow{name: "tunnel connection to a provider's private address whose next hop is outside", layer: outsideTunnelConnect4, iface: tun, nextHop: phys, remote: "10.8.0.1", proto: "tcp", rport: 443, want: false}},
		{full, blockFlow{name: "ipv6 tunnel connection to a private address whose next hop is outside", layer: outsideTunnelConnect6, iface: tun, nextHop: phys, remote: "fd12:3456::1", proto: "tcp", rport: 443, want: false}},
		{full, blockFlow{name: "tunnel connection to a private address", layer: outsideTunnelConnect4, iface: tun, remote: "10.8.0.1", proto: "tcp", rport: 443, want: true}},
		{full, blockFlow{name: "tunnel dns whose next hop is outside", layer: outsideTunnelConnect4, iface: tun, nextHop: phys, remote: "192.168.1.1", proto: "udp", rport: 53, want: false}},
		{full, blockFlow{name: "download judged again as its packet comes in", layer: outsideTunnelConnect4, iface: tun, arrived: tun, remote: "1.1.1.1", proto: "tcp", rport: 443, want: true}},
		{full, blockFlow{name: "ipv6 stream judged again as its packet comes in", layer: outsideTunnelConnect6, iface: tun, arrived: tun, remote: "2606:4700::1111", proto: "udp", rport: 443, want: true}},
		{full, blockFlow{name: "new peer through the tunnel", layer: outsideTunnelAccept4, iface: tun, arrived: tun, remote: "8.8.4.4", proto: "udp", lport: 40000, rport: 50000, want: true}},
		{full, blockFlow{name: "new ipv6 peer through the tunnel", layer: outsideTunnelAccept6, iface: tun, arrived: tun, remote: "2606:4700::1111", proto: "udp", lport: 40000, rport: 50000, want: true}},
		{full, blockFlow{name: "packet to the tunnel's address from outside", layer: outsideTunnelAccept4, iface: tun, arrived: phys, remote: "8.8.4.4", proto: "udp", lport: 40000, rport: 50000, want: false}},
		{full, blockFlow{name: "packet by the tunnel to another adapter's address", layer: outsideTunnelAccept4, iface: phys, arrived: tun, remote: "8.8.4.4", proto: "udp", lport: 40000, rport: 50000, want: false}},
		{full, blockFlow{name: "accepted tunnel connection", layer: outsideTunnelAccept4, iface: tun, remote: "8.8.4.4", proto: "tcp", lport: 40000, rport: 50000, want: true}},
		{full, blockFlow{name: "accepted ipv6 tunnel connection", layer: outsideTunnelAccept6, iface: tun, remote: "2606:4700::1111", proto: "tcp", lport: 40000, rport: 50000, want: true}},
		{full, blockFlow{name: "lan packet to the tunnel's address", layer: outsideTunnelAccept4, iface: tun, arrived: phys, remote: "192.168.1.20", proto: "tcp", lport: 445, rport: 50000, want: false}},
		{full, blockFlow{name: "ipv6 lan packet to the tunnel's address", layer: outsideTunnelAccept6, iface: tun, arrived: phys, remote: "fd12:3456::1", proto: "tcp", lport: 445, rport: 50000, want: false}},
		{full, blockFlow{name: "packet from a fake address outside", layer: outsideTunnelAccept6, iface: phys, arrived: phys, remote: "fc00:4000::4", proto: "udp", lport: 40000, rport: 443, want: false}},
		{full, blockFlow{name: "fake address in the tunnel", layer: outsideTunnelConnect6, iface: tun, remote: "fc00:4000::4", proto: "tcp", rport: 443, want: true}},
		{full, blockFlow{name: "mihomo's fake address outside", layer: outsideTunnelConnect6, iface: phys, remote: "fc00:4000::4", proto: "tcp", rport: 443, want: false}},
		{full, blockFlow{name: "xray's fake address outside", layer: outsideTunnelConnect6, iface: phys, remote: "fc00::4", proto: "udp", rport: 443, want: false}},
		{full, blockFlow{name: "the service to a fake address outside", layer: outsideTunnelConnect6, service: true, iface: phys, remote: "fc00::4", proto: "tcp", rport: 443, want: false}},
		{full, blockFlow{name: "fake address whose next hop is outside", layer: outsideTunnelConnect6, iface: tun, nextHop: phys, remote: "fc00:4000::4", proto: "tcp", rport: 443, want: false}},
		{full, blockFlow{name: "ipv6 lan", layer: outsideTunnelConnect6, iface: phys, remote: "fd12:3456::1", proto: "tcp", rport: 445, want: true}},
		{full, blockFlow{name: "hotspot app to the internet", layer: outsideTunnelConnect4, iface: hot, remote: "8.8.8.8", proto: "tcp", rport: 443, want: false}},
		{full, blockFlow{name: "hotspot dhcp to the pc", layer: outsideTunnelAccept4, iface: hot, remote: "192.168.137.20", proto: "udp", lport: 67, rport: 68, want: true}},
		{full, blockFlow{name: "hotspot dns to the pc", layer: outsideTunnelAccept4, iface: hot, remote: "192.168.137.20", proto: "udp", lport: 53, rport: 40000, want: true}},
		{full, blockFlow{name: "loopback", layer: outsideTunnelConnect4, iface: 1, remote: "127.0.0.1", proto: "tcp", rport: 80, loopback: true, want: true}},
		{lanOff, blockFlow{name: "dhcp broadcast", layer: outsideTunnelConnect4, iface: phys, remote: "255.255.255.255", proto: "udp", lport: 68, rport: 67, want: true}},
		{lanOff, blockFlow{name: "dhcp renewal on the lan", layer: outsideTunnelConnect4, iface: phys, remote: "192.168.1.1", proto: "udp", lport: 68, rport: 67, want: true}},
		{lanOff, blockFlow{name: "dhcp renewal", layer: outsideTunnelConnect4, iface: phys, remote: "203.0.113.5", proto: "udp", lport: 68, rport: 67, want: false}},
		{lanOff, blockFlow{name: "dhcp answer on the lan", layer: outsideTunnelAccept4, iface: phys, remote: "192.168.1.1", proto: "udp", lport: 68, rport: 67, want: true}},
		{lanOff, blockFlow{name: "dhcp answer", layer: outsideTunnelAccept4, iface: phys, remote: "203.0.113.5", proto: "udp", lport: 68, rport: 67, want: true}},
		{lanOff, blockFlow{name: "dhcp answer from cgnat", layer: outsideTunnelAccept4, iface: phys, remote: "100.64.1.1", proto: "udp", lport: 68, rport: 67, want: true}},
		{lanOff, blockFlow{name: "lan with local networks off", layer: outsideTunnelConnect4, iface: phys, remote: "192.168.1.10", proto: "tcp", rport: 445, want: false}},
		{outsideTunnelSpec{}, blockFlow{name: "no service sid", layer: outsideTunnelConnect4, service: true, iface: phys, remote: "1.1.1.1", proto: "tcp", rport: 443, want: false}},
	}
	for _, c := range cases {
		got, by := blockDecide(outsideTunnelFilters(c.spec), c.flow)
		if got != c.flow.want {
			t.Errorf("%s: permit=%v by %s, want %v", c.flow.name, got, by, c.flow.want)
		}
	}
}

func TestFailedReinstallKeepsTheLANChoiceAndTheServicePermit(t *testing.T) {
	const sid = "S-1-5-80-1-2-3-4-5"
	remembered := outsideTunnelSpec{TunLUID: 42, HotspotLUID: 7}
	kept := keptTrafficBlockSpec(remembered, true)
	if kept.TunLUID != 42 || kept.HotspotLUID != 7 || !kept.LocalNetworks || kept.ServiceSID != "" {
		t.Fatalf("kept = %+v", kept)
	}
	filters := outsideTunnelFilters(liveServiceSpec(kept, sid))
	if !hasLayer(filters, "permit service", outsideTunnelConnect4) || !conditionText(findNamed(t, filters, "permit service"), "user", sid) {
		t.Fatal("the service permit followed the empty stored sid")
	}
	if !hasWeight(filters, outsideTunnelWeightLAN) {
		t.Fatal("the user's LAN choice was dropped")
	}
	for _, filter := range outsideTunnelFilters(kept) {
		if filter.Name == "permit service" {
			t.Fatal("a spec with no sid permitted the service")
		}
	}

	last := outsideTunnelSpec{ServiceSID: "S-1-5-80-9", TunLUID: 7, LocalNetworks: false, HotspotLUID: 3}
	kept = keptTrafficBlockSpec(last, true)
	if kept.TunLUID != 7 || kept.HotspotLUID != 3 || !kept.LocalNetworks {
		t.Fatalf("last good spec = %+v", kept)
	}
	installed := liveServiceSpec(kept, sid)
	if installed.ServiceSID != sid {
		t.Fatalf("permit sid = %s", installed.ServiceSID)
	}
}

func TestDisabledBlockAllIsNotOn(t *testing.T) {
	layers := len(outsideTunnelLayers) + 2
	if trafficBlockEnforcing(layers, 1) {
		t.Fatal("a disabled block-all counted as on")
	}
	if trafficBlockEnforcing(layers-1, 0) {
		t.Fatal("a missing block-all counted as on")
	}
	if trafficBlockEnforcing(len(outsideTunnelLayers), 0) {
		t.Fatal("ALE block-alls without the forward layers counted as on")
	}
	if !trafficBlockEnforcing(layers, 0) {
		t.Fatal("a block-all on every layer counted as off")
	}
	on, local := trafficBlockAfterSync(trafficBlockSnapshot{}, false)
	if on || local {
		t.Fatalf("gone provider: on=%t local=%t", on, local)
	}
	on, local = trafficBlockAfterSync(trafficBlockSnapshot{Stored: true, Local: true, Enforcing: false}, true)
	if on || !local {
		t.Fatalf("disabled set that could not be installed: on=%t local=%t", on, local)
	}
	on, local = trafficBlockAfterSync(trafficBlockSnapshot{Stored: true, Local: true, Enforcing: true}, true)
	if !on || !local {
		t.Fatalf("enforcing set whose refresh failed: on=%t local=%t", on, local)
	}
	on, local = trafficBlockAfterSync(trafficBlockSnapshot{Stored: true, Local: false, Enforcing: false}, false)
	if !on || local {
		t.Fatalf("reinstalled set: on=%t local=%t", on, local)
	}
}

func TestEngineStartIgnoresTheRetiredBlockKey(t *testing.T) {
	if _, err := optsFromRequest(EngineStartRequest{Opts: map[string]string{"blockOutsideTunnel": "1"}}, "xray"); err != nil {
		t.Fatal(err)
	}
}

func TestHoldBetweenSessionsUsesTheSwitchsFilters(t *testing.T) {
	for _, local := range []bool{false, true} {
		spec := outsideTunnelSpec{
			ServiceSID: "S-1-5-80-9", TunLUID: 7, LocalNetworks: local,
			HotspotLUID: 8, HotspotMAC: [6]byte{2, 2}, UplinkMACs: [][6]byte{{2, 1}},
		}
		want := slices.DeleteFunc(outsideTunnelFilters(spec), func(f outsideTunnelFilter) bool { return f.Name == "permit hotspot frames" })
		if got := betweenSessionsFilters(spec); !reflect.DeepEqual(got, want) {
			t.Errorf("local networks %t: the hold's filters are not the switch's without the guests' frames:\n%+v\n%+v", local, got, want)
		}
	}
}

func TestTrafficBlockFrameSets(t *testing.T) {
	uplink, hotspot := [6]byte{2, 1}, [6]byte{2, 2}
	spec := outsideTunnelSpec{UplinkMACs: [][6]byte{uplink}, HotspotMAC: hotspot}
	for _, boot := range []bool{false, true} {
		filters := outsideTunnelFilters(spec)
		if boot {
			filters = outsideTunnelBootFilters(spec)
		}
		var frames, blocks int
		types := map[string]bool{}
		for _, filter := range filters {
			if filter.Layer != outsideTunnelFrame {
				if !slices.Contains(outsideTunnelLayers, filter.Layer) {
					t.Errorf("unexpected layer %s", filter.Layer)
				}
				continue
			}
			frames++
			if filter.Permit {
				want := uplink
				if filter.Name == "permit hotspot frames" {
					want = hotspot
					if boot {
						t.Error("boot set permits the hotspot")
					}
				}
				if filter.Weight != 15 || filter.Hard || len(filter.Conditions) != 1 ||
					filter.Conditions[0].Field != "interfaceMAC" || !slices.Equal(filter.Conditions[0].Raw, want[:]) {
					t.Errorf("bad frame permit: %+v", filter)
				}
				continue
			}
			blocks++
			if filter.Weight != 0 || len(filter.Conditions) != 2 || filter.Conditions[0].Field != "etherType" ||
				filter.Conditions[1].Field != "connectorless" {
				t.Errorf("bad frame block: %+v", filter)
				continue
			}
			types[filter.Conditions[0].Text] = true
		}
		want := 4
		if boot {
			want = 3
		}
		if frames != want || blocks != 2 || !types["0x0800"] || !types["0x86dd"] {
			t.Errorf("boot %t: %d frame filters, %d blocks, types %v", boot, frames, blocks, types)
		}
	}
	permit := trafficBlockFramePermit()
	if !permit.Permit || permit.Hard || permit.Weight != 14 || permit.Layer != outsideTunnelFrame ||
		len(permit.Conditions) != 1 || permit.Conditions[0].Field != "connectorless" {
		t.Errorf("bad dynamic permit: %+v", permit)
	}
}

type blockFlow struct {
	name     string
	layer    string
	service  bool
	iface    uint64
	nextHop  uint64 // of a packet that leaves; 0 for iface
	arrived  uint64 // the interface a packet came in by; it has no next hop then
	remote   string
	proto    string
	lport    int
	rport    int
	loopback bool
	want     bool
}

func blockDecide(filters []outsideTunnelFilter, flow blockFlow) (bool, string) {
	best := -1
	for i, filter := range filters {
		if !blockMatch(filter, flow) {
			continue
		}
		if best < 0 || filter.Weight > filters[best].Weight {
			best = i
		}
	}
	if best < 0 {
		return true, "no filter"
	}
	return filters[best].Permit, filters[best].Name
}

func blockMatch(filter outsideTunnelFilter, flow blockFlow) bool {
	if filter.Layer != flow.layer {
		return false
	}
	by := map[string][]outsideTunnelCondition{}
	for _, condition := range filter.Conditions {
		by[condition.Field] = append(by[condition.Field], condition)
	}
	for field, conditions := range by {
		any := false
		for _, condition := range conditions {
			switch field {
			case "user":
				any = flow.service && condition.Text != ""
			case "interface":
				any = any || condition.LUID == flow.iface
			case "nextHop":
				any = any || flow.arrived == 0 && condition.LUID == cmp.Or(flow.nextHop, flow.iface)
			case "arrival":
				any = any || condition.LUID == flow.arrived
			case "loopback":
				any = flow.loopback
			case "protocol":
				any = any || condition.Text == flow.proto
			case "localPort", "icmpType":
				any = any || condition.Text == strconv.Itoa(flow.lport)
			case "remotePort", "icmpCode":
				any = any || condition.Text == strconv.Itoa(flow.rport)
			case "remoteAddr":
				prefix, err := netip.ParsePrefix(condition.Text)
				addr, err2 := netip.ParseAddr(flow.remote)
				any = any || (err == nil && err2 == nil && prefix.Contains(addr))
			case "localAddr":
				any = true
			default:
				return false
			}
		}
		if !any {
			return false
		}
	}
	return true
}

func conditionText(filter outsideTunnelFilter, field, text string) bool {
	for _, condition := range filter.Conditions {
		if condition.Field == field && condition.Text == text {
			return true
		}
	}
	return false
}

func conditionLUID(filter outsideTunnelFilter, luid uint64) bool {
	for _, condition := range filter.Conditions {
		if condition.Field == "interface" && condition.LUID == luid {
			return true
		}
	}
	return false
}

func hasWeight(filters []outsideTunnelFilter, weight uint8) bool {
	for _, filter := range filters {
		if filter.Weight == weight {
			return true
		}
	}
	return false
}

func hasLayer(filters []outsideTunnelFilter, name, layer string) bool {
	for _, filter := range filters {
		if filter.Name == name && filter.Layer == layer {
			return true
		}
	}
	return false
}

func weightOf(t *testing.T, filters []outsideTunnelFilter, name string) uint8 {
	t.Helper()
	return findNamed(t, filters, name).Weight
}

func findNamed(t *testing.T, filters []outsideTunnelFilter, name string) outsideTunnelFilter {
	t.Helper()
	for _, filter := range filters {
		if filter.Name == name {
			return filter
		}
	}
	t.Fatalf("no filter %q", name)
	return outsideTunnelFilter{}
}
