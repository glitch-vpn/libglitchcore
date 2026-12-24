package xrayconfig

import (
	"encoding/json"
	"math"
	"net/url"
	"strconv"
	"strings"

	xrayConf "github.com/xtls/xray-core/infra/conf"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
)

const (
	// mKCP's usual sizes. No server sees the client's, so one outside them is
	// brought in rather than refused: every packet a connection waits on holds a
	// buffer of 8 KiB, and a smaller one or a slower pace makes them more. The
	// widest packet counts what the masks add to it, or each full one would leave
	// in two fragments, which some networks drop.
	minKCPMTU, maxKCPMTU, defaultKCPMTU = 576, 1452, 1350
	minKCPTTI, maxKCPTTI, defaultKCPTTI = 10, 100, 50
	maxKCPWindow                        = 4096
	// What waits to be sent or answered: a tenth of a second's at the pace, and
	// never more than 4 MiB of buffers for one connection.
	maxKCPSending = 512
)

// kcpPace reads the client's own packet size and interval. One that is no number
// is left out.
func kcpPace(q url.Values) *xrayConf.KCPConfig {
	read := func(key string) *uint32 {
		value, err := strconv.ParseInt(strings.TrimSpace(q.Get(key)), 10, 64)
		if err != nil {
			return nil
		}
		bounded := uint32(min(max(value, 0), math.MaxUint32))
		return &bounded
	}
	return &xrayConf.KCPConfig{Mtu: read("mtu"), Tti: read("tti")}
}

// boundKCPPace settles how fast an mKCP stream sends under its masks and how much
// it holds, whoever wrote the settings.
func boundKCPPace(pace *xrayConf.KCPConfig, mask *xrayConf.FinalMask) {
	bound := func(value *uint32, fallback, least, most uint32) *uint32 {
		if value != nil {
			fallback = *value
		}
		bounded := min(max(fallback, least), max(least, most))
		return &bounded
	}
	pace.Mtu = bound(pace.Mtu, defaultKCPMTU, minKCPMTU, uint32(max(maxKCPMTU-maskedGrowth(mask), 0)))
	pace.Tti = bound(pace.Tti, defaultKCPTTI, minKCPTTI, maxKCPTTI)
	// In megabytes a second: what fills maxKCPWindow within an interval.
	most := maxKCPWindow * *pace.Mtu * (1000 / *pace.Tti) >> 20
	pace.UpCap = bound(pace.UpCap, 5, 1, most)
	pace.DownCap = bound(pace.DownCap, 20, 1, most)
	pace.CwndMultiplier = bound(pace.CwndMultiplier, 1, 1, maxKCPSending)
	sending := min(*pace.UpCap<<20/10, maxKCPSending**pace.Mtu)
	pace.MaxSendingWindow = &sending
}

var kcpHeaders = map[string]string{
	"dns": "dns", "dtls": "dtls", "srtp": "srtp", "utp": "utp",
	"wechat": "wechat", "wechat-video": "wechat", "wireguard": "wireguard",
}

// kcpMasks adds the masks that seed and headerType stand for. An mKCP server
// from before Xray's masks always seals its packets, with the seed or a fixed
// key, so a link that names neither still wears one. fm names every mask, and
// so does a link that gives the packet sizes with neither of the two.
func kcpMasks(mask *xrayConf.FinalMask, q url.Values) (*xrayConf.FinalMask, error) {
	seed, header := q.Get("seed"), q.Get("headerType")
	named := strings.TrimSpace(q.Get("fm")) != "" && mask != nil && len(mask.Udp) != 0
	sized := q.Has("mtu") || q.Has("tti") || q.Get("fm") != ""
	if named || sized && seed == "" && !q.Has("headerType") {
		return mask, nil
	}
	return legacyKCPMasks(mask, seed, header, q.Get("host"))
}

// legacyKCPMasks puts the masks that a seed and a header of the older settings
// stand for on the inside of mask. Only a DNS header asks for a host.
func legacyKCPMasks(mask *xrayConf.FinalMask, seed, header, host string) (*xrayConf.FinalMask, error) {
	legacy := []xrayConf.Mask{legacyKCPMask("", seed)}
	if header = strings.ToLower(strings.TrimSpace(header)); header != "" && header != "none" {
		name, ok := kcpHeaders[header]
		if !ok {
			return nil, linkverdict.New(linkverdict.Unsupported, "the mKCP header type is not supported")
		}
		if name != "dns" {
			host = ""
		}
		legacy = append(legacy, legacyKCPMask(name, host))
	}
	if mask == nil {
		mask = &xrayConf.FinalMask{}
	}
	mask.Udp = append(legacy, mask.Udp...)
	return mask, nil
}

func legacyKCPMask(header, value string) xrayConf.Mask {
	raw, _ := json.Marshal(xrayConf.MkcpLegacy{Header: header, Value: value})
	settings := json.RawMessage(raw)
	return xrayConf.Mask{Type: "mkcp-legacy", Settings: &settings}
}
