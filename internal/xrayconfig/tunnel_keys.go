//go:build !no_xray

package xrayconfig

import (
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/awgconfig"
	"github.com/glitch-vpn/libglitchcore/internal/documentlink"
)

// TunnelKeys are the pairs of keys the WireGuard servers of a stored document
// are greeted with.
func TunnelKeys(link string) []string {
	if link = strings.TrimSpace(link); documentlink.Scheme(link) != documentlink.Xray {
		return nil
	}
	doc, err := documentlink.Parse(link)
	if err != nil {
		return nil
	}
	var pairs []string
	for _, ob := range doc.Outbounds {
		if !strings.EqualFold(textOf(ob, "protocol"), "wireguard") {
			continue
		}
		settings := object(ob, "settings")
		peers, _ := get(settings, "peers").([]any)
		for _, peer := range peers {
			if peer, ok := peer.(fields); ok {
				pairs = append(pairs, awgconfig.KeyPair(textOf(settings, "secretkey"), textOf(peer, "publickey")))
			}
		}
	}
	return pairs
}
