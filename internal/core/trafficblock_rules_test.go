package core

import (
	"net/netip"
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

func TestHotspotPermitUsesTheKnownAdapterWhenListingFails(t *testing.T) {
	spec := outsideTunnelSpec{HotspotLUID: 42, HotspotDirect: true, TunLUID: 9}
	next, write := planHotspotPermit(spec, true, 0, false, false, true)
	if !write || next.HotspotLUID != 42 || next.HotspotDirect || !next.HotspotTunnel {
		t.Fatalf("permit = %+v, write %t", next, write)
	}
}

func TestTrafficBlockFiltersOmitWhatTheSpecDoesNotAsk(t *testing.T) {
	filters := outsideTunnelFilters(outsideTunnelSpec{})
	for _, filter := range filters {
		switch filter.Name {
		case "permit service", "permit lan", "permit hotspot dhcp", "permit hotspot dns", "permit tunnel",
			"permit forward tunnel", "permit forward lan", "permit forward hotspot":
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
			"permit forward tunnel", "permit forward hotspot":
			t.Errorf("boot set has %s", filter.Name)
		}
	}
	if hasLayer(filters, "permit own virtual", outsideTunnelConnect4) || !hasLayer(filters, "block all", outsideTunnelForward4) || !hasLayer(filters, "block all", outsideTunnelForward6) {
		t.Fatal("boot set kept a virtual-adapter permit or dropped a forward block")
	}
	if !hasLayer(filters, "permit forward lan", outsideTunnelForward4) {
		t.Fatal("boot set dropped forwarded LAN while local networks are on")
	}
	if !hasWeight(filters, outsideTunnelWeightLoopback) || !hasWeight(filters, outsideTunnelWeightDHCP) || !hasWeight(filters, outsideTunnelWeightDNS) || !hasWeight(filters, outsideTunnelWeightBlock) {
		t.Fatal("boot set is missing loopback, dhcp, the dns block or the block")
	}
	if !hasWeight(filters, outsideTunnelWeightLAN) {
		t.Fatal("boot set dropped LAN while local networks are on")
	}
	off := outsideTunnelBootFilters(outsideTunnelSpec{})
	if hasWeight(off, outsideTunnelWeightLAN) {
		t.Fatal("boot set permitted LAN with local networks off")
	}
	forwarded := blockFlow{name: "boot forward", layer: outsideTunnelForward4, iface: 4, egress: 5, remote: "1.1.1.1", want: false}
	if permit, by := blockDecide(filters, forwarded); permit {
		t.Fatalf("boot forwarded internet permitted by %s", by)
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
	layers := len(outsideTunnelLayers) + len(outsideTunnelForwardLayers)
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

func TestForwardedFlows(t *testing.T) {
	const tun, phys, hot, wsl = uint64(0x1111), uint64(0x2222), uint64(0x3333), uint64(0x4444)
	full := outsideTunnelSpec{ServiceSID: "S-1-5-80-1", TunLUID: tun, LocalNetworks: true, HotspotLUID: hot}
	lanOff := full
	lanOff.LocalNetworks = false
	direct := lanOff
	direct.HotspotDirect = true
	held := lanOff
	viaTunnel := full
	viaTunnel.HotspotTunnel = true
	noHot := lanOff
	noHot.HotspotLUID = 0
	filters := outsideTunnelFilters(full)
	if len(filters) > outsideTunnelFilterCap {
		t.Fatalf("filter count = %d", len(filters))
	}
	for _, filter := range filters {
		if filter.Layer != outsideTunnelForward4 && filter.Layer != outsideTunnelForward6 {
			continue
		}
		for _, condition := range filter.Conditions {
			switch condition.Field {
			case "user", "app", "remotePort", "localPort", "protocol":
				t.Errorf("%s on %s matches %s", filter.Name, filter.Layer, condition.Field)
			}
		}
	}
	for _, layer := range outsideTunnelForwardLayers {
		if !hasLayer(filters, "block all", layer) || !hasLayer(outsideTunnelFilters(lanOff), "block all", layer) {
			t.Errorf("forward layer %s has no block", layer)
		}
	}
	cases := []struct {
		spec outsideTunnelSpec
		flow blockFlow
	}{
		{full, blockFlow{name: "wsl to the internet", layer: outsideTunnelForward4, iface: wsl, egress: phys, remote: "1.1.1.1", want: false}},
		{full, blockFlow{name: "wsl out the tunnel", layer: outsideTunnelForward4, iface: wsl, egress: tun, remote: "1.1.1.1", want: true}},
		{full, blockFlow{name: "wsl to the lan", layer: outsideTunnelForward4, iface: wsl, egress: phys, remote: "192.168.1.10", want: true}},
		{lanOff, blockFlow{name: "wsl to the lan, local networks off", layer: outsideTunnelForward4, iface: wsl, egress: phys, remote: "192.168.1.10", want: false}},
		{full, blockFlow{name: "wsl to cgnat", layer: outsideTunnelForward4, iface: wsl, egress: phys, remote: "100.64.1.1", want: false}},
		{full, blockFlow{name: "reply from the tunnel to wsl", layer: outsideTunnelForward4, iface: tun, egress: wsl, remote: "172.28.0.2", want: true}},
		{lanOff, blockFlow{name: "reply from the tunnel to wsl, local networks off", layer: outsideTunnelForward4, iface: tun, egress: wsl, remote: "172.28.0.2", want: false}},
		{lanOff, blockFlow{name: "reply from the physical nic to wsl", layer: outsideTunnelForward4, iface: phys, egress: wsl, remote: "172.28.0.2", want: false}},
		{full, blockFlow{name: "tunnel arrival forwarded out the physical nic", layer: outsideTunnelForward4, iface: tun, egress: phys, remote: "1.1.1.1", want: false}},
		{direct, blockFlow{name: "hotspot guest to the internet", layer: outsideTunnelForward4, iface: hot, egress: phys, remote: "8.8.8.8", want: true}},
		{direct, blockFlow{name: "reply out the hotspot", layer: outsideTunnelForward4, iface: phys, egress: hot, remote: "192.168.137.20", want: true}},
		{held, blockFlow{name: "hotspot guest while the switch holds", layer: outsideTunnelForward4, iface: hot, egress: phys, remote: "8.8.8.8", want: false}},
		{viaTunnel, blockFlow{name: "hotspot guest out a physical nic while tunneled", layer: outsideTunnelForward4, iface: hot, egress: phys, remote: "8.8.8.8", want: false}},
		{viaTunnel, blockFlow{name: "hotspot guest out the tunnel", layer: outsideTunnelForward4, iface: hot, egress: tun, remote: "8.8.8.8", want: true}},
		{viaTunnel, blockFlow{name: "reply from the tunnel to the hotspot", layer: outsideTunnelForward4, iface: tun, egress: hot, remote: "8.8.8.8", want: true}},
		{noHot, blockFlow{name: "hotspot guest with sharing off", layer: outsideTunnelForward4, iface: hot, egress: phys, remote: "8.8.8.8", want: false}},
		{lanOff, blockFlow{name: "hotspot guest ipv6", layer: outsideTunnelForward6, iface: hot, egress: phys, remote: "2001:db8::1", want: false}},
		{full, blockFlow{name: "forwarded ipv6 to the lan", layer: outsideTunnelForward6, iface: wsl, egress: phys, remote: "fe80::1", want: true}},
		{lanOff, blockFlow{name: "forwarded ipv6 to the internet", layer: outsideTunnelForward6, iface: wsl, egress: phys, remote: "2001:db8::1", want: false}},
		{full, blockFlow{name: "neither tunnel nor lan nor hotspot", layer: outsideTunnelForward4, iface: phys, egress: phys, remote: "9.9.9.9", want: false}},
		{full, blockFlow{name: "pc to wsl", layer: outsideTunnelConnect4, iface: wsl, remote: "172.28.0.2", proto: "tcp", rport: 22, want: true}},
		{lanOff, blockFlow{name: "pc to wsl, local networks off", layer: outsideTunnelConnect4, iface: wsl, remote: "172.28.0.2", proto: "tcp", rport: 22, want: false}},
		{full, blockFlow{name: "wsl to a pc service", layer: outsideTunnelAccept4, iface: wsl, remote: "172.28.0.1", proto: "tcp", lport: 22, rport: 40000, want: true}},
		{lanOff, blockFlow{name: "pc to the internet on a private adapter", layer: outsideTunnelConnect4, iface: wsl, remote: "1.1.1.1", proto: "tcp", rport: 443, want: false}},
		{lanOff, blockFlow{name: "pc to wsl on the physical adapter", layer: outsideTunnelConnect4, iface: phys, remote: "172.28.0.2", proto: "tcp", rport: 22, want: false}},
		{lanOff, blockFlow{name: "pc to the lan with local networks off", layer: outsideTunnelConnect4, iface: phys, remote: "192.168.1.10", proto: "tcp", rport: 445, want: false}},
	}
	for _, c := range cases {
		got, by := blockDecide(outsideTunnelFilters(c.spec), c.flow)
		if got != c.flow.want {
			t.Errorf("%s: permit=%v by %s, want %v", c.flow.name, got, by, c.flow.want)
		}
	}
	boot := outsideTunnelBootFilters(lanOff)
	guest := blockFlow{layer: outsideTunnelForward4, iface: hot, egress: phys, remote: "8.8.8.8"}
	if permit, by := blockDecide(boot, guest); permit {
		t.Fatalf("boot set permitted a hotspot guest by %s", by)
	}
	for _, filter := range outsideTunnelFilters(full) {
		if filter.Name == "permit own virtual" {
			t.Fatal("a virtual-adapter permit was installed")
		}
	}
}

type blockFlow struct {
	name     string
	layer    string
	service  bool
	iface    uint64
	egress   uint64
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
			case "forwardInterface":
				any = any || condition.LUID == flow.egress
			case "loopback":
				any = flow.loopback
			case "protocol":
				any = any || condition.Text == flow.proto
			case "localPort", "icmpType":
				any = any || condition.Text == strconv.Itoa(flow.lport)
			case "remotePort", "icmpCode":
				any = any || condition.Text == strconv.Itoa(flow.rport)
			case "remoteAddr", "destAddr":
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
