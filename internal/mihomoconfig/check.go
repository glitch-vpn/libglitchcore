//go:build !no_mihomo

package mihomoconfig

import (
	"fmt"
	"maps"
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/documentlink"

	"github.com/metacubex/mihomo/adapter"
	C "github.com/metacubex/mihomo/constant"
)

// CheckLink checks the pool and named-hop builds without dialing.
func CheckLink(link, fingerprint string) (bool, error) {
	check := func(fp string) (bool, error) {
		path, err := standalonePath(link, fp)
		if err != nil {
			return false, err
		}
		if documentlink.Scheme(strings.TrimSpace(link)) != documentlink.Mihomo {
			err = checkProxy(path[0])
		}
		return err == nil && refuseEchLookup(path[0]) == nil, err
	}
	later, err := check(fingerprint)
	if ValidFingerprint(strings.TrimSpace(fingerprint)) {
		// Named hops keep the link fingerprint even if the override was refused.
		later, _ = check("")
	}
	return later, err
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
	if documentlink.Scheme(strings.TrimSpace(link)) == documentlink.Mihomo {
		return openDocument(link)
	}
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

type proxyChain struct {
	C.Proxy
	closeHops func() error
}

func (c *proxyChain) Close() error {
	return c.closeHops()
}

func openDocument(link string) (C.Proxy, error) {
	path, err := documentPath(strings.TrimSpace(link), "probe", "")
	if err != nil {
		return nil, err
	}
	exit, closeAll, err := buildHops(path)
	if err != nil {
		return nil, errDocumentProxy
	}
	return &proxyChain{exit, closeAll}, nil
}
