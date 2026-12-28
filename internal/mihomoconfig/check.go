//go:build !no_mihomo

package mihomoconfig

import (
	"fmt"
	"maps"
	"net/netip"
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
	quickenIdleWorker(pmap)
	return parseProxy(pmap)
}

// quickenIdleWorker has anytls's worker look every six seconds, the least it
// takes: it outlives Close by one look, half a minute by default, and a ping
// opens a proxy up to four times.
func quickenIdleWorker(proxy map[string]any) {
	if proxy["type"] == "anytls" {
		proxy["idle-session-check-interval"] = 6
	}
}

// OpenProxyBy is OpenProxy whose sockets are dialer's and whose server names are
// found by lookup: mihomo hands dialer a name only where it dials TCP.
func OpenProxyBy(link, fingerprint string, dialer C.Dialer, lookup func(host string) (netip.Addr, error)) (C.Proxy, error) {
	path, err := standalonePath(link, fingerprint)
	if err != nil {
		return nil, fmt.Errorf("parse link: %w", err)
	}
	if err := refuseEchLookup(path[0]); err != nil {
		return nil, err
	}
	if err := resolveUDPServers(path[0], lookup); err != nil {
		return nil, err
	}
	// Mihomo keeps dialer's own error to itself, so ask before it dials.
	if server, _ := path[0]["server"].(string); server != "" {
		if _, err := lookup(server); err != nil {
			return nil, err
		}
	}
	for _, hop := range path {
		quickenIdleWorker(hop)
	}
	exit, closeAll, err := buildHops(path, dialer)
	if err != nil {
		return nil, errDocumentProxy // the error could quote the link
	}
	return &proxyChain{exit, closeAll}, nil
}

// TunnelKeys are the pairs of keys a WireGuard link opens its tunnels with. A
// server answers one tunnel of a pair: the last to greet it.
func TunnelKeys(link string) (pairs [][2]string) {
	proxy, err := standaloneProxyMap(link, "")
	if err != nil || proxy["type"] != "wireguard" {
		return nil
	}
	own, _ := decodeWireGuardKey(proxy["private-key"].(string))
	peers, _ := proxy["peers"].([]map[string]any)
	for _, peer := range append(peers, proxy) {
		public, _ := peer["public-key"].(string)
		if server, ok := decodeWireGuardKey(public); ok {
			pairs = append(pairs, [2]string{own, server})
		}
	}
	return pairs
}

// SendsInTheClear says that the protocol which names the target, the last hop's in
// a document, hides it by nothing of its own.
func SendsInTheClear(link string) bool {
	path, err := standalonePath(link, "")
	if err != nil {
		return false
	}
	exit := path[len(path)-1]
	unset := func(option string) bool {
		value, _ := exit[option].(string)
		return value == "" || strings.EqualFold(value, "none")
	}
	switch exit["type"] {
	case "socks5":
		return exit["tls"] != true
	case "vless":
		return unset("encryption") && (exit["tls"] != true || downloadsInTheClear(exit))
	case "ss", "ssr":
		return unset("cipher") || strings.EqualFold(fmt.Sprint(exit["cipher"]), "dummy")
	}
	return false
}

// downloadsInTheClear is for the answers, which XHTTP can bring by a stream of
// their own.
func downloadsInTheClear(proxy map[string]any) bool {
	if proxy["network"] != "xhttp" {
		return false
	}
	download := object(object(proxy["xhttp-opts"])["download-settings"])
	return download != nil && download["tls"] != true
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
