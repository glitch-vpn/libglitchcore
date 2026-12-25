package mihomoconfig

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/component/proxydialer"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	D "github.com/miekg/dns"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
)

// hopLookupTimeout bounds all the lookups for one hop.
const hopLookupTimeout = 10 * time.Second

// udpProxyTypes dial their server over UDP, where mihomo looks the host up
// with its own resolver and so outside the hop before it.
var udpProxyTypes = []any{"hysteria2", "tuic", "wireguard", "ssr", "mieru"}

// DefaultHopResolver is the DNS server (TCP, port 53) a later hop's name is
// asked of, through the hop before it, when the caller names none.
const DefaultHopResolver = "1.1.1.1:53"

var ErrEchLookup = linkverdict.New(linkverdict.Unsafe, "a later hop must provide its ECH config list so the lookup does not bypass the preceding hop")

// refuseEchLookup: ech=1 with no config list makes mihomo look the name up
// with its own resolver.
func refuseEchLookup(proxy map[string]any) error {
	for _, key := range []string{"xhttp-opts", "download-settings", "plugin-opts"} {
		if nested, ok := proxy[key].(map[string]any); ok && refuseEchLookup(nested) != nil {
			return ErrEchLookup
		}
	}
	if ech, ok := proxy["ech-opts"].(map[string]any); ok && ech["enable"] == true && (ech["config"] == nil || ech["config"] == "") {
		return ErrEchLookup
	}
	return nil
}

// ParseRawConfig binds lookups to this generation of the session's proxies.
// Groups already hold these *adapter.Proxy pointers.
func ParseRawConfig(raw *config.RawConfig, resolver string) (*config.Config, error) {
	cfg, err := config.ParseRawConfig(raw)
	if err != nil {
		return nil, err
	}
	for _, hop := range raw.Proxy {
		proxy := cfg.Proxies[hop["name"].(string)]
		var via C.Dialer
		if name, ok := hop["dialer-proxy"].(string); ok {
			via = proxydialer.New(cfg.Proxies[name], true)
		}
		if hop["type"] == "mieru" {
			own, err := parseAdapter(hop, via)
			if err != nil {
				return nil, err
			}
			proxy.(*adapter.Proxy).ProxyAdapter = own.Adapter()
		}
		if via != nil {
			bindHop(proxy, hop, via, resolver)
		}
	}
	return cfg, nil
}

// A TCP connection to a SOCKS or Shadowsocks server can pass the name
// unchanged. Native UDP would resolve the same name outside the chain.
type resolvingHop struct {
	C.ProxyAdapter
	settings   map[string]any
	via        C.Dialer
	resolver   string
	packetOnly bool
	life       context.Context
	cancel     context.CancelFunc
	busy       chan struct{}
	resolved   C.Proxy
}

func bindHop(proxy C.Proxy, settings map[string]any, via C.Dialer, resolver string) {
	udp, upload, download := hopLookups(settings)
	if !udp && !upload && !download {
		return
	}
	if resolver == "" {
		resolver = DefaultHopResolver
	}
	life, cancel := context.WithCancel(context.Background())
	p := proxy.(*adapter.Proxy)
	p.ProxyAdapter = &resolvingHop{
		ProxyAdapter: p.ProxyAdapter, settings: settings, via: via, resolver: resolver,
		packetOnly: settings["type"] == "ss" || settings["type"] == "socks5",
		life:       life, cancel: cancel, busy: make(chan struct{}, 1),
	}
}

func (h *resolvingHop) DialContext(ctx context.Context, md *C.Metadata) (C.Conn, error) {
	if err := h.life.Err(); err != nil {
		return nil, err
	}
	if h.packetOnly {
		return h.ProxyAdapter.DialContext(ctx, md)
	}
	p, err := h.open(ctx)
	if err != nil {
		return nil, err
	}
	return p.DialContext(ctx, md)
}

func (h *resolvingHop) ListenPacketContext(ctx context.Context, md *C.Metadata) (C.PacketConn, error) {
	p, err := h.open(ctx)
	if err != nil {
		return nil, err
	}
	return p.ListenPacketContext(ctx, md)
}

// Cache only successes. A waiter can leave while another dial is resolving.
func (h *resolvingHop) open(ctx context.Context) (C.Proxy, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-h.life.Done():
		return nil, h.life.Err()
	case h.busy <- struct{}{}:
	}
	defer func() { <-h.busy }()
	if err := h.life.Err(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if h.resolved != nil {
		return h.resolved, nil
	}
	ctx, cancel := context.WithTimeout(ctx, hopLookupTimeout)
	defer cancel()
	stop := context.AfterFunc(h.life, cancel)
	defer stop()
	settings := maps.Clone(h.settings)
	if err := resolveUDPServers(settings, func(host string) (netip.Addr, error) {
		return lookupThrough(ctx, h.via, h.resolver, host)
	}); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, linkverdict.New(linkverdict.Engine, "cannot resolve server through preceding hop")
	}
	proxy, err := parseAdapter(settings, h.via)
	if err != nil {
		return nil, linkverdict.New(linkverdict.Engine, "cannot build resolved hop")
	}
	h.resolved = proxy
	return proxy, nil
}

func (h *resolvingHop) Close() error {
	h.cancel()
	h.busy <- struct{}{}
	defer func() { <-h.busy }()
	if h.resolved != nil {
		return errors.Join(h.resolved.Close(), h.ProxyAdapter.Close())
	}
	return h.ProxyAdapter.Close()
}

func hopLookups(proxy map[string]any) (server, upload, download bool) {
	usesUDP := slices.Contains(udpProxyTypes, proxy["type"]) ||
		proxy["network"] == "mkcp" || proxy["network"] == "kcp" ||
		proxy["type"] == "socks5" || proxy["type"] == "ss" && proxy["udp-over-tcp"] != true
	server = usesUDP && namesAHost(proxy)
	if proxy["type"] == "tuic" && proxy["ip"] != nil && proxy["ip"] != "" {
		server = false
	}
	xhttp, _ := proxy["xhttp-opts"].(map[string]any)
	ds, _ := xhttp["download-settings"].(map[string]any)
	return server, xhttp != nil && isXHTTPH3(proxy["alpn"]) && namesAHost(proxy), isXHTTPH3(ds["alpn"]) && namesAHost(ds)
}

// resolveUDPServers gives a proxy the addresses lookup finds in place of the
// names it would dial over UDP, which mihomo looks up with its own resolver. A
// name TLS verifies stays.
func resolveUDPServers(proxy map[string]any, lookup func(host string) (netip.Addr, error)) error {
	udpHop, udpUpload, udpDownload := hopLookups(proxy)
	// Nested maps also belong to the settings saved for the next network reset.
	var download map[string]any
	if udpUpload || udpDownload {
		x := maps.Clone(proxy["xhttp-opts"].(map[string]any))
		proxy["xhttp-opts"] = x
		if ds, ok := x["download-settings"].(map[string]any); ok {
			download = maps.Clone(ds)
			x["download-settings"] = download
		}
	}
	answers := map[string]string{}
	resolve := func(entry map[string]any) error {
		host, _ := entry["server"].(string)
		if host == "" {
			return nil
		}
		if _, err := netip.ParseAddr(host); err == nil {
			return nil
		}
		if _, ok := answers[host]; !ok {
			addr, err := lookup(host)
			if err != nil {
				return err
			}
			answers[host] = addr.String()
		}
		entry["server"] = answers[host]
		return nil
	}
	resolveXHTTP := func(entry map[string]any) error {
		host := entry["server"]
		if err := resolve(entry); err != nil {
			return err
		}
		if name, _ := entry["servername"].(string); name == "" {
			entry["servername"] = host
		}
		return nil
	}
	if udpUpload {
		if err := resolveXHTTP(proxy); err != nil {
			return err
		}
		if _, ok := download["servername"]; download != nil && !ok {
			download["servername"] = ""
		}
	}
	if udpDownload {
		if err := resolveXHTTP(download); err != nil {
			return err
		}
	}
	if !udpHop {
		return nil
	}
	host := proxy["server"]
	if err := resolve(proxy); err != nil {
		return err
	}
	switch proxy["type"] {
	case "socks5":
		if proxy["tls"] == true && proxy["skip-cert-verify"] != true && proxy["name-cert-verify"] == nil {
			proxy["name-cert-verify"] = host
		}
	case "vmess":
		if proxy["servername"] == nil || proxy["servername"] == "" {
			proxy["servername"] = host
		}
	case "hysteria2", "tuic":
		if proxy["sni"] == nil || proxy["sni"] == "" {
			proxy["sni"] = host
		}
	}
	peers, _ := proxy["peers"].([]map[string]any)
	if len(peers) > 0 {
		peers = slices.Clone(peers)
		proxy["peers"] = peers
	}
	for i, peer := range peers {
		peer = maps.Clone(peer)
		peers[i] = peer
		if err := resolve(peer); err != nil {
			return err
		}
	}
	return nil
}

// namesAHost: the hop, or one of its WireGuard peers, is given by name.
func namesAHost(proxy map[string]any) bool {
	isName := func(entry map[string]any) bool {
		host, _ := entry["server"].(string)
		_, err := netip.ParseAddr(host)
		return host != "" && err != nil
	}
	if isName(proxy) {
		return true
	}
	peers, _ := proxy["peers"].([]map[string]any)
	return slices.ContainsFunc(peers, isName)
}

// lookupThrough asks resolver for host's A record, then its AAAA, over TCP
// dialled through via.
func lookupThrough(ctx context.Context, via C.Dialer, resolver, host string) (netip.Addr, error) {
	var last error
	for _, qtype := range []uint16{D.TypeA, D.TypeAAAA} {
		if ctx.Err() != nil {
			return netip.Addr{}, ctx.Err()
		}
		addr, err := queryThrough(ctx, via, resolver, host, qtype)
		if err == nil {
			return addr, nil
		}
		last = err
	}
	return netip.Addr{}, last
}

func queryThrough(ctx context.Context, via C.Dialer, resolver, host string, qtype uint16) (netip.Addr, error) {
	conn, err := via.DialContext(ctx, "tcp", resolver)
	if err != nil {
		return netip.Addr{}, err
	}
	closeConn := sync.OnceFunc(func() { _ = conn.Close() })
	defer closeConn()
	stop := context.AfterFunc(ctx, closeConn)
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	co := &D.Conn{Conn: conn}
	query := new(D.Msg)
	query.SetQuestion(D.Fqdn(host), qtype)
	query.RecursionDesired = true
	if err := co.WriteMsg(query); err != nil {
		return netip.Addr{}, err
	}
	reply, err := co.ReadMsg()
	if err != nil {
		return netip.Addr{}, err
	}
	for _, rr := range reply.Answer {
		switch rr := rr.(type) {
		case *D.A:
			if addr, ok := netip.AddrFromSlice(rr.A.To4()); ok {
				return addr, nil
			}
		case *D.AAAA:
			if addr, ok := netip.AddrFromSlice(rr.AAAA); ok {
				return addr, nil
			}
		}
	}
	return netip.Addr{}, errors.New("no address in the answer")
}

// buildHops chains the hops. The first one dials by via, mihomo's own way for nil.
func buildHops(hops []map[string]any, via C.Dialer) (C.Proxy, func() error, error) {
	var built []C.Proxy
	closeAll := func() error {
		var err error
		for _, proxy := range slices.Backward(built) {
			err = errors.Join(err, proxy.Close())
		}
		return err
	}
	for i, hop := range hops {
		proxy, err := parseAdapter(hop, via)
		if err != nil {
			closeAll()
			return nil, nil, err
		}
		if i > 0 {
			bindHop(proxy, hop, via, DefaultHopResolver)
		}
		built = append(built, proxy)
		via = proxydialer.New(proxy, false)
	}
	return built[len(built)-1], closeAll, nil
}
