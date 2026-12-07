//go:build !no_mihomo

package mihomoconfig

import (
	"fmt"
	"maps"
	"strings"

	"github.com/metacubex/mihomo/adapter"
	C "github.com/metacubex/mihomo/constant"
)

// CheckLink checks the pool and named-hop builds without dialing.
func CheckLink(link, fingerprint string) (bool, error) {
	pmap, err := standaloneProxyMap(link, fingerprint)
	if err == nil {
		err = checkProxy(pmap)
	}
	if !ValidFingerprint(strings.TrimSpace(fingerprint)) {
		return err == nil && refuseEchLookup(pmap) == nil, err
	}
	// Named hops keep the link fingerprint even if the override was refused.
	hop, hopErr := standaloneProxyMap(link, "")
	return hopErr == nil && refuseEchLookup(hop) == nil && checkProxy(hop) == nil, err
}

func checkProxy(pmap map[string]any) error {
	if pmap["type"] == "anytls" {
		// Disable only session reuse; the idle worker sleeps even after Close.
		pmap = maps.Clone(pmap)
		pmap["disable-reuse"] = true
	}
	proxy, err := parseProxy(pmap)
	if err != nil {
		return err
	}
	return proxy.Close()
}

func OpenProxy(link string) (C.Proxy, error) {
	pmap, err := standaloneProxyMap(link, "")
	if err != nil {
		return nil, fmt.Errorf("parse link: %w", err)
	}
	return parseProxy(pmap)
}

func parseProxy(pmap map[string]any) (C.Proxy, error) {
	proxy, err := adapter.ParseProxy(pmap)
	if err != nil {
		return nil, fmt.Errorf("build proxy: %w", err)
	}
	return proxy, nil
}
