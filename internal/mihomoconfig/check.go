//go:build !no_mihomo

package mihomoconfig

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/documentlink"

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

func OpenProxy(link, fingerprint string) (C.Proxy, error) {
	if documentlink.Scheme(strings.TrimSpace(link)) == documentlink.Mihomo {
		return openDocument(link, fingerprint)
	}
	pmap, err := standaloneProxyMap(link, fingerprint)
	if err != nil {
		return nil, fmt.Errorf("parse link: %w", err)
	}
	return parseProxy(pmap)
}

// OpenProxyBy is OpenProxy whose sockets are dialer's and whose server names are
// found by lookup: mihomo hands dialer a name only where it dials TCP.
func OpenProxyBy(link, fingerprint string, dialer C.Dialer, lookup func(host string) (netip.Addr, error)) (C.Proxy, error) {
	path, err := pingPath(link, fingerprint)
	if err != nil {
		return nil, fmt.Errorf("parse link: %w", err)
	}
	first := path[0]
	if err := refuseEchLookup(first); err != nil {
		return nil, err
	}
	if server, _ := first["server"].(string); server != "" {
		if _, err := lookup(server); err != nil {
			return nil, err
		}
	}
	// These send UDP to their server for UDP alone, which no ping is.
	if !slices.Contains([]any{"ss", "ssr", "socks5"}, first["type"]) {
		if err := resolveUDPServers(first, lookup); err != nil {
			return nil, err
		}
	}
	exit, closeAll, err := buildHops(path, dialer)
	if err != nil {
		return nil, fmt.Errorf("build proxy: %w", err)
	}
	return &proxyChain{exit, closeAll}, nil
}

// pingPath is the proxies a link is dialed through, this machine's own dial first.
func pingPath(link, fingerprint string) ([]map[string]any, error) {
	if documentlink.Scheme(strings.TrimSpace(link)) == documentlink.Mihomo {
		return documentPath(strings.TrimSpace(link), "probe", fingerprint)
	}
	proxy, err := standaloneProxyMap(link, fingerprint)
	return []map[string]any{proxy}, err
}

func parseProxy(pmap map[string]any) (C.Proxy, error) {
	proxy, err := parseAdapter(pmap, nil)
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

func openDocument(link, fingerprint string) (C.Proxy, error) {
	path, err := documentPath(strings.TrimSpace(link), "probe", fingerprint)
	if err != nil {
		return nil, err
	}
	exit, closeAll, err := buildHops(path, nil)
	if err != nil {
		return nil, errDocumentProxy
	}
	return &proxyChain{exit, closeAll}, nil
}
