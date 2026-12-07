//go:build !no_mihomo

package mihomoconfig

import (
	"fmt"
	"maps"
	"strings"

	"github.com/metacubex/mihomo/adapter"
	C "github.com/metacubex/mihomo/constant"
)

// CheckLink builds and closes one adapter without using it to dial.
func CheckLink(link, fingerprint string) (laterHop bool, err error) {
	pmap, err := standaloneProxyMap(link, fingerprint)
	if err != nil {
		return false, err
	}
	if err := checkProxy(pmap); err != nil {
		return false, err
	}
	if ValidFingerprint(strings.TrimSpace(fingerprint)) {
		// Named hops use the link fingerprint, not the main pool's override.
		pmap, err = standaloneProxyMap(link, "")
		if err != nil || refuseEchLookup(pmap) != nil {
			return false, nil
		}
		return checkProxy(pmap) == nil, nil
	}
	return refuseEchLookup(pmap) == nil, nil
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
