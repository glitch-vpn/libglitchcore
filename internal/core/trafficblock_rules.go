/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 *
 * The condition sets for the tunnel interface, loopback, DHCP, NDP and the
 * port-53 block are ported from wireguard-windows tunnel/firewall/rules.go.
 * The weights, the service permit and the hotspot's DHCP and DNS are this
 * core's traffic block.
 */

package core

// Traffic-block filter weights. A higher weight is decided first inside the
// sublayer, so the service permit beats the port-53 block, and that block
// beats a LAN permit: DNS to a private resolver stays off the tunnel. A fake
// address means something in the tunnel alone, to the service too.
const (
	outsideTunnelWeightTun      = 15
	outsideTunnelWeightFake     = 14
	outsideTunnelWeightService  = 13
	outsideTunnelWeightLoopback = 13
	outsideTunnelWeightDNS      = 12
	outsideTunnelWeightAstray   = 12
	outsideTunnelWeightDHCP     = 11
	outsideTunnelWeightLAN      = 10
	outsideTunnelWeightBlock    = 0
)

// ALE layers the block is installed on, IPv4 and IPv6, connect and recv-accept.
const (
	outsideTunnelConnect4 = "connect4"
	outsideTunnelAccept4  = "accept4"
	outsideTunnelConnect6 = "connect6"
	outsideTunnelAccept6  = "accept6"
	outsideTunnelFrame    = "inbound ethernet"
)

// Layers every TCP segment that leaves passes, open connections' too.
const (
	outsideTunnelSegment4 = "segment4"
	outsideTunnelSegment6 = "segment6"
)

// outsideTunnelSpec is everything the filter list is built from. The server's
// address is not a permit: the service is, so a server's address is not opened
// to every application. ServiceSID is the service's own SID (S-1-5-80-…),
// never the token user and never an application id.
type outsideTunnelSpec struct {
	ServiceSID    string
	TunLUID       uint64
	LocalNetworks bool
	HotspotLUID   uint64
	HotspotMAC    [6]byte
	UplinkMACs    [][6]byte
}

// outsideTunnelCondition is one match. The same Field repeated on one filter
// is a logical OR; different fields are a logical AND. "interface" is the one
// that has the local address, "nextHop" the one a packet leaves by, "arrival"
// the one it came in by.
type outsideTunnelCondition struct {
	Field string
	Text  string
	Raw   []byte
	LUID  uint64
}

// outsideTunnelFilter is one filter. Hard is FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT.
type outsideTunnelFilter struct {
	Name       string
	Layer      string
	Weight     uint8
	Permit     bool
	Hard       bool
	Conditions []outsideTunnelCondition
}

// outsideTunnelFilterCap is how many filter keys one set (persistent, or
// boot-time) uses. The list has to stay under it.
const outsideTunnelFilterCap = 96

var outsideTunnelLayers = []string{
	outsideTunnelConnect4,
	outsideTunnelAccept4,
	outsideTunnelConnect6,
	outsideTunnelAccept6,
}

// Private ranges the LAN permit covers. 100.64/10 is not one of them.
var outsideTunnelLAN4 = []string{
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"169.254.0.0/16",
	"224.0.0.0/4",
	"255.255.255.255/32",
}

var outsideTunnelLAN6 = []string{
	"fe80::/10",
	"fc00::/7",
	"ff00::/8",
}

func keptTrafficBlockSpec(remembered outsideTunnelSpec, local bool) outsideTunnelSpec {
	remembered.LocalNetworks = local
	return remembered
}

// trafficBlockSnapshot is a provider plus its persistent block-all filters.
// Stored is the user's choice, which a service start installs again. A wait
// and a notKept tombstone are not that choice: Record carries them.
// Enforcing is the choice actually dropping traffic: one block-all on every
// ALE layer and both Ethernet frame blocks, all enabled.
type trafficBlockSnapshot struct {
	Stored    bool
	Local     bool
	Enforcing bool
	Record    trafficBlockRecord
}

func trafficBlockEnforcing(blockAll, disabled int) bool {
	return blockAll >= len(outsideTunnelLayers)+2 && disabled == 0
}

// trafficBlockAfterSync is the block a service start reports. A provider that
// is gone is not installed again. A set that is missing or disabled and could
// not be installed is not reported as on.
func trafficBlockAfterSync(snap trafficBlockSnapshot, failed bool) (on bool, local bool) {
	if !snap.Stored {
		return false, false
	}
	if failed && !snap.Enforcing {
		return false, snap.Local
	}
	return true, snap.Local
}

func liveServiceSpec(spec outsideTunnelSpec, sid string) outsideTunnelSpec {
	spec.ServiceSID = sid
	return spec
}

// outsideTunnelFilters is the persistent set on the ALE layers, in the order of
// the weights, with a separate Ethernet frame set.
func outsideTunnelFilters(spec outsideTunnelSpec) []outsideTunnelFilter {
	var filters []outsideTunnelFilter
	if spec.ServiceSID != "" {
		filters = append(filters, onAllLayers("permit service", outsideTunnelWeightService, true, true, []outsideTunnelCondition{
			{Field: "user", Text: spec.ServiceSID},
		})...)
	}
	if spec.TunLUID != 0 {
		filters = append(filters, onAllLayers("permit tunnel", outsideTunnelWeightTun, true, false, []outsideTunnelCondition{
			{Field: "interface", LUID: spec.TunLUID},
			{Field: "nextHop", LUID: spec.TunLUID},
		})...)
		filters = append(filters, onAllLayers("permit tunnel arrivals", outsideTunnelWeightTun, true, false, []outsideTunnelCondition{
			{Field: "interface", LUID: spec.TunLUID},
			{Field: "arrival", LUID: spec.TunLUID},
		})...)
		filters = append(filters, onAllLayers("block tunnel astray", outsideTunnelWeightAstray, false, false, []outsideTunnelCondition{
			{Field: "interface", LUID: spec.TunLUID},
		})...)
	}
	filters = append(filters, outsideTunnelBaseFilters(spec)...)
	if spec.HotspotLUID != 0 {
		filters = append(filters, hotspotToPCFilters(spec.HotspotLUID)...)
	}
	return append(filters, outsideTunnelFrameFilters(spec, false)...)
}

// betweenSessionsFilters is the persistent set for a hold between sessions. A
// hold parks no adapter, and a parked one is what keeps the guests' traffic
// from the uplink, so their frames are held as they are at boot.
func betweenSessionsFilters(spec outsideTunnelSpec) []outsideTunnelFilter {
	spec.HotspotMAC = [6]byte{}
	return outsideTunnelFilters(spec)
}

func outsideTunnelBootFilters(spec outsideTunnelSpec) []outsideTunnelFilter {
	return append(outsideTunnelBaseFilters(spec), outsideTunnelFrameFilters(spec, true)...)
}

func outsideTunnelFrameFilters(spec outsideTunnelSpec, boot bool) []outsideTunnelFilter {
	var filters []outsideTunnelFilter
	permit := func(name string, mac [6]byte) {
		filters = append(filters, outsideTunnelFilter{
			Name: name, Layer: outsideTunnelFrame, Weight: 15, Permit: true,
			Conditions: []outsideTunnelCondition{{Field: "interfaceMAC", Raw: mac[:]}},
		})
	}
	for _, mac := range spec.UplinkMACs {
		permit("permit uplink frames", mac)
	}
	if !boot && spec.HotspotMAC != ([6]byte{}) {
		permit("permit hotspot frames", spec.HotspotMAC)
	}
	for _, etherType := range []string{"0x0800", "0x86dd"} {
		filters = append(filters, outsideTunnelFilter{
			Name: "block virtual frames", Layer: outsideTunnelFrame, Weight: outsideTunnelWeightBlock,
			Conditions: []outsideTunnelCondition{
				{Field: "etherType", Text: etherType},
				{Field: "connectorless"},
			},
		})
	}
	return filters
}

func trafficBlockFramePermit() outsideTunnelFilter {
	return outsideTunnelFilter{
		Name: "permit virtual frames while parked", Layer: outsideTunnelFrame, Weight: 14, Permit: true,
		Conditions: []outsideTunnelCondition{{Field: "connectorless"}},
	}
}

func outsideTunnelBaseFilters(spec outsideTunnelSpec) []outsideTunnelFilter {
	var filters []outsideTunnelFilter
	filters = append(filters, onAllLayers("permit loopback", outsideTunnelWeightLoopback, true, false, []outsideTunnelCondition{
		{Field: "loopback", Text: "1"},
	})...)
	filters = append(filters, onAllLayers("block dns", outsideTunnelWeightDNS, false, false, []outsideTunnelCondition{
		{Field: "remotePort", Text: "53"},
		{Field: "protocol", Text: "udp"},
		{Field: "protocol", Text: "tcp"},
	})...)
	for _, layer := range []string{outsideTunnelConnect6, outsideTunnelAccept6} {
		filters = append(filters, outsideTunnelFilter{
			Name: "block fake addresses", Layer: layer, Weight: outsideTunnelWeightFake,
			Conditions: []outsideTunnelCondition{{Field: "remoteAddr", Text: fakeIPv6Pools.String()}},
		})
	}
	filters = append(filters, dhcpFilters()...)
	filters = append(filters, ndpFilters()...)
	if spec.LocalNetworks {
		filters = append(filters, lanFilters()...)
	}
	filters = append(filters, onAllLayers("block all", outsideTunnelWeightBlock, false, false, nil)...)
	return filters
}

// hotspotToPCFilters permits DHCP and DNS that the PC serves to hotspot
// guests, on that adapter, and nothing else the guests or the PC send on it.
// Hotspot clients are IPv4 only.
func hotspotToPCFilters(luid uint64) []outsideTunnelFilter {
	var filters []outsideTunnelFilter
	for _, layer := range []string{outsideTunnelConnect4, outsideTunnelAccept4} {
		filters = append(filters, outsideTunnelFilter{
			Name:   "permit hotspot dhcp",
			Layer:  layer,
			Weight: outsideTunnelWeightLAN,
			Permit: true,
			Conditions: []outsideTunnelCondition{
				{Field: "interface", LUID: luid},
				{Field: "protocol", Text: "udp"},
				{Field: "localPort", Text: "67"},
				{Field: "remotePort", Text: "68"},
			},
		})
		filters = append(filters, outsideTunnelFilter{
			Name:   "permit hotspot dns",
			Layer:  layer,
			Weight: outsideTunnelWeightLAN,
			Permit: true,
			Conditions: []outsideTunnelCondition{
				{Field: "interface", LUID: luid},
				{Field: "protocol", Text: "udp"},
				{Field: "protocol", Text: "tcp"},
				{Field: "localPort", Text: "53"},
			},
		})
	}
	return filters
}

func onAllLayers(name string, weight uint8, permit, hard bool, conditions []outsideTunnelCondition) []outsideTunnelFilter {
	filters := make([]outsideTunnelFilter, 0, len(outsideTunnelLayers))
	for _, layer := range outsideTunnelLayers {
		filters = append(filters, outsideTunnelFilter{
			Name:       name,
			Layer:      layer,
			Weight:     weight,
			Permit:     permit,
			Hard:       hard,
			Conditions: conditions,
		})
	}
	return filters
}

func onLayers(name string, weight uint8, layers []string, conditions []outsideTunnelCondition) []outsideTunnelFilter {
	filters := make([]outsideTunnelFilter, 0, len(layers))
	for _, layer := range layers {
		filters = append(filters, outsideTunnelFilter{
			Name:       name,
			Layer:      layer,
			Weight:     weight,
			Permit:     true,
			Conditions: conditions,
		})
	}
	return filters
}

func dhcpv4RequestConditions() []outsideTunnelCondition {
	conditions := []outsideTunnelCondition{
		{Field: "protocol", Text: "udp"},
		{Field: "localPort", Text: "68"},
		{Field: "remotePort", Text: "67"},
	}
	for _, prefix := range outsideTunnelLAN4 {
		conditions = append(conditions, outsideTunnelCondition{Field: "remoteAddr", Text: prefix})
	}
	return conditions
}

// A reply to the client's UDP 68 from UDP 67 is allowed from any address.
// A modem in bridge mode answers from a public or CGNAT address.
func dhcpv4ResponseConditions() []outsideTunnelCondition {
	return []outsideTunnelCondition{
		{Field: "protocol", Text: "udp"},
		{Field: "localPort", Text: "68"},
		{Field: "remotePort", Text: "67"},
	}
}

func dhcpFilters() []outsideTunnelFilter {
	var filters []outsideTunnelFilter
	filters = append(filters, outsideTunnelFilter{
		Name:       "permit dhcpv4 request",
		Layer:      outsideTunnelConnect4,
		Weight:     outsideTunnelWeightDHCP,
		Permit:     true,
		Conditions: dhcpv4RequestConditions(),
	})
	filters = append(filters, outsideTunnelFilter{
		Name:       "permit dhcpv4 response",
		Layer:      outsideTunnelAccept4,
		Weight:     outsideTunnelWeightDHCP,
		Permit:     true,
		Conditions: dhcpv4ResponseConditions(),
	})
	filters = append(filters, outsideTunnelFilter{
		Name:   "permit dhcpv6 request",
		Layer:  outsideTunnelConnect6,
		Weight: outsideTunnelWeightDHCP,
		Permit: true,
		Conditions: []outsideTunnelCondition{
			{Field: "protocol", Text: "udp"},
			{Field: "remoteAddr", Text: "ff02::1:2/128"},
			{Field: "remoteAddr", Text: "ff05::1:3/128"},
			{Field: "remotePort", Text: "547"},
			{Field: "localAddr", Text: "fe80::/10"},
			{Field: "localPort", Text: "546"},
		},
	})
	filters = append(filters, outsideTunnelFilter{
		Name:   "permit dhcpv6 response",
		Layer:  outsideTunnelAccept6,
		Weight: outsideTunnelWeightDHCP,
		Permit: true,
		Conditions: []outsideTunnelCondition{
			{Field: "protocol", Text: "udp"},
			{Field: "remoteAddr", Text: "fe80::/10"},
			{Field: "remotePort", Text: "547"},
			{Field: "localAddr", Text: "fe80::/10"},
			{Field: "localPort", Text: "546"},
		},
	})
	return filters
}

func ndpFilters() []outsideTunnelFilter {
	icmp := func(name, layer, kind string, remote string) outsideTunnelFilter {
		conditions := []outsideTunnelCondition{
			{Field: "protocol", Text: "icmpv6"},
			{Field: "icmpType", Text: kind},
			{Field: "icmpCode", Text: "0"},
		}
		if remote != "" {
			conditions = append(conditions, outsideTunnelCondition{Field: "remoteAddr", Text: remote})
		}
		return outsideTunnelFilter{
			Name:       name,
			Layer:      layer,
			Weight:     outsideTunnelWeightDHCP,
			Permit:     true,
			Conditions: conditions,
		}
	}
	return []outsideTunnelFilter{
		icmp("permit ndp 133", outsideTunnelConnect6, "133", "ff02::2/128"),
		icmp("permit ndp 134", outsideTunnelAccept6, "134", "fe80::/10"),
		icmp("permit ndp 135", outsideTunnelConnect6, "135", ""),
		icmp("permit ndp 135", outsideTunnelAccept6, "135", ""),
		icmp("permit ndp 136", outsideTunnelConnect6, "136", ""),
		icmp("permit ndp 136", outsideTunnelAccept6, "136", ""),
		icmp("permit ndp 137", outsideTunnelAccept6, "137", "fe80::/10"),
	}
}

func lanFilters() []outsideTunnelFilter {
	var filters []outsideTunnelFilter
	for _, prefix := range outsideTunnelLAN4 {
		filters = append(filters, onLayers("permit lan", outsideTunnelWeightLAN, []string{outsideTunnelConnect4, outsideTunnelAccept4}, []outsideTunnelCondition{
			{Field: "remoteAddr", Text: prefix},
		})...)
	}
	for _, prefix := range outsideTunnelLAN6 {
		filters = append(filters, onLayers("permit lan", outsideTunnelWeightLAN, []string{outsideTunnelConnect6, outsideTunnelAccept6}, []outsideTunnelCondition{
			{Field: "remoteAddr", Text: prefix},
		})...)
	}
	return filters
}
