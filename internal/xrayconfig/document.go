//go:build !no_xray

package xrayconfig

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/documentlink"
	"github.com/glitch-vpn/libglitchcore/internal/hysterialink"
	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/sharelink"
	"github.com/glitch-vpn/libglitchcore/internal/vlessencryption"
	"github.com/glitch-vpn/libglitchcore/internal/vmesslink"
	"github.com/glitch-vpn/libglitchcore/internal/xhttplink"
	xrayConf "github.com/xtls/xray-core/infra/conf"
)

var errDocumentSettings = linkverdict.New(linkverdict.Invalid, "invalid Xray outbound settings")

type fields = map[string]any

func (res *BuildResult) addDocument(link, tag, via string, resolve dialResolver) (server string, err error) {
	// Third-party decoders can panic or quote the entire credential.
	defer func() {
		if recover() != nil {
			err = errDocumentSettings
		}
	}()
	doc, err := documentlink.Parse(link)
	if err != nil {
		return "", linkverdict.UnsupportedDocument()
	}
	items := doc.Outbounds
	for _, item := range items {
		if err := checkDocumentValues(item); err != nil {
			return "", err
		}
	}
	// Build the entire chain before adding any tags. A pool can leave out
	// an unresolved relay and must then leave out its dependents too.
	type hop struct {
		tag, host string
		ob        *xrayConf.OutboundDetourConfig
		vision    bool
	}
	hops := make([]hop, len(items)+1)
	hops[0].tag = tag
	for i := range items {
		hops[i+1].tag = fmt.Sprintf("xd-%d-%s", i+1, tag)
	}
	hops[len(items)].tag = via
	for i, item := range items {
		dial := dialResolver(keepHost)
		if hops[i+1].tag == "" {
			dial = resolve
		}
		h := &hops[i]
		h.ob, h.host, h.vision, err = documentOutbound(item, h.tag, dial)
		if err != nil {
			return "", err
		}
		if i > 0 && h.ob.Protocol == "http" && needsDatagrams(hops[i-1].ob) {
			return "", errHTTPRelay
		}
	}
	for i, h := range hops[:len(items)] {
		if h.vision {
			res.VisionTags[h.tag] = true
		}
		if err := res.addHop(h.ob, link, h.host, hops[i+1].tag); err != nil {
			return "", err
		}
	}
	return hops[0].host, nil
}

// The stored reader rejects duplicate folded names. Take the original out
// before writing a canonical key so Xray never sees two spellings.
func take(m fields, key string) any {
	for name, v := range m {
		if strings.EqualFold(name, key) {
			delete(m, name)
			return v
		}
	}
	return nil
}

func get(m fields, key string) any {
	return (documentlink.Document{Scheme: documentlink.Xray}).Field(m, key)
}

func textOf(m fields, key string) string {
	s, _ := get(m, key).(string)
	return s
}

func object(m fields, key string) fields {
	v, _ := get(m, key).(fields)
	return v
}

// Xray reads the environment while unmarshaling an address or a port.
func checkDocumentValues(v any) error {
	switch v := v.(type) {
	case fields:
		for k, value := range v {
			if strings.EqualFold(k, "certificateFile") || strings.EqualFold(k, "keyFile") {
				return linkverdict.New(linkverdict.Unsafe, "Xray certificates and keys must be inline")
			}
			if err := checkDocumentValues(value); err != nil {
				return err
			}
		}
	case []any:
		for _, value := range v {
			if err := checkDocumentValues(value); err != nil {
				return err
			}
		}
	case string:
		if strings.HasPrefix(strings.TrimSpace(v), "env:") {
			return linkverdict.New(linkverdict.Unsafe, "Xray settings cannot read the environment")
		}
	}
	return nil
}

func flatten(m fields, key string) error {
	raw := take(m, key)
	if raw == nil {
		return nil
	}
	list, ok := raw.([]any)
	if key == "users" && ok && len(list) == 0 {
		return nil
	}
	if len(list) != 1 {
		return linkverdict.New(linkverdict.Unsupported, "expected one Xray server and one user")
	}
	entry, ok := list[0].(fields)
	if !ok {
		return errDocumentSettings
	}
	seen := make(map[string]bool, len(m))
	for k := range m {
		seen[xhttplink.FoldName(k)] = true
	}
	for k, value := range entry {
		if seen[xhttplink.FoldName(k)] {
			return errDocumentSettings
		}
		m[k] = value
	}
	return nil
}

func documentHost(host string) string {
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	if host == "" || len(host) > 253 || strings.ContainsAny(host, "/:\\@?#%[]") || strings.ContainsFunc(host, unicode.IsSpace) || strings.ContainsFunc(host, unicode.IsControl) {
		return ""
	}
	return host
}

func documentOutbound(item fields, tag string, resolve dialResolver) (*xrayConf.OutboundDetourConfig, string, bool, error) {
	protocol := strings.ToLower(textOf(item, "protocol"))
	settings := object(item, "settings")
	key := "servers"
	switch protocol {
	case "vless", "vmess":
		key = "vnext"
	case "trojan", "shadowsocks", "socks", "http", "hysteria", "wireguard":
	case "":
		return nil, "", false, linkverdict.UnsupportedDocument()
	default:
		return nil, "", false, linkverdict.New(linkverdict.Unsupported, "unsupported Xray outbound protocol")
	}
	if get(item, "proxysettings") != nil {
		return nil, "", false, linkverdict.New(linkverdict.Unsupported, "unresolved Xray proxySettings")
	}
	stream, err := documentStream(get(item, "streamsettings"), protocol)
	if err != nil {
		return nil, "", false, err
	}
	if protocol == "wireguard" {
		return wireGuardDocument(settings, tag, stream, resolve)
	}
	if err := flatten(settings, key); err != nil {
		return nil, "", false, err
	}
	if err := flatten(settings, "users"); err != nil {
		return nil, "", false, err
	}
	host := documentHost(textOf(settings, "address"))
	port, ok := get(settings, "port").(json.Number)
	p, portErr := strconv.ParseUint(port.String(), 10, 16)
	if host == "" || !ok || portErr != nil || p == 0 {
		return nil, "", false, errDocumentSettings
	}
	vision := false
	switch protocol {
	case "vless", "vmess":
		if textOf(settings, "id") == "" {
			return nil, "", false, errDocumentSettings
		}
		value := take(settings, "multiplex")
		mux, _ := value.(fields)
		if value != nil && mux == nil {
			return nil, "", false, errDocumentSettings
		}
		if mux == nil {
			old := object(item, "mux")
			if get(old, "enabled") == true {
				mux = old
				take(mux, "enabled")
				if get(mux, "concurrency") == nil {
					mux["concurrency"] = 8
				}
				for _, key := range []string{"concurrency", "xudpconcurrency"} {
					if get(mux, key) == json.Number("-1") {
						take(mux, key)
					}
				}
				if *stream.Network == "xhttp" {
					// Xray servers up to 26.11 end a pool that carries TCP over
					// XHTTP, whose own XMUX already shares the connections.
					take(mux, "concurrency")
				}
			}
		}
		if protocol == "vmess" {
			if settings["security"], err = vmesslink.Cipher(fmt.Sprint(cmp.Or(take(settings, "security"), any("")))); err != nil {
				return nil, "", false, err
			}
		}
		if protocol == "vless" {
			take(settings, "reverse")
			// Xray starts one perpetual preconnect loop per unit.
			take(settings, "testpre")
			if seed := get(settings, "testseed"); seed != nil {
				var sizes []uint32
				raw, _ := json.Marshal(seed)
				// Vision subtracts the content length from the long padding
				// and passes both random bounds to crypto/rand.
				if json.Unmarshal(raw, &sizes) != nil || len(sizes) >= 4 && (sizes[0] > sizes[2] || sizes[1] == 0 || sizes[3] == 0 || sizes[1] > 65535 || sizes[2] > 65535 || sizes[3] > 65535) {
					return nil, "", false, errDocumentSettings
				}
			}
			value := take(settings, "encryption")
			encryption, ok := value.(string)
			if !ok && value != nil {
				return nil, "", false, errDocumentSettings
			}
			encryption, err = vlessencryption.Normalize(encryption)
			if err != nil {
				return nil, "", false, errDocumentSettings
			}
			settings["encryption"] = encryption
			vision = strings.Contains(textOf(settings, "flow"), "vision")
			if err := checkVision(textOf(settings, "flow"), encryption, stream); err != nil {
				return nil, "", false, err
			}
			if vision && mux != nil {
				take(mux, "concurrency")
			}
		}
		if mux != nil {
			settings["multiplex"] = mux
		}
	case "shadowsocks":
		if err := checkSSCipher(textOf(settings, "method")); err != nil {
			return nil, "", false, err
		}
		named := sharelink.Shadowsocks{Params: url.Values{"plugin": {textOf(settings, "plugin")}}}
		if err := named.WithoutPlugin(); err != nil {
			return nil, "", false, err
		}
	case "socks":
		if len(textOf(settings, "user")) > 255 || len(textOf(settings, "pass")) > 255 {
			return nil, "", false, errDocumentSettings
		}
	case "http":
		if t := stream.TLSSettings; t != nil && t.ServerName == "" {
			t.ServerName = host
		}
		// Xray executes HTTP proxy header values as Go templates.
		for _, value := range object(settings, "headers") {
			if v, _ := value.(string); strings.Contains(v, "{{") {
				return nil, "", false, linkverdict.New(linkverdict.Unsafe, "Xray HTTP header templates are not supported")
			}
		}
	}
	if (protocol == "hysteria") != (*stream.Network == "hysteria") {
		return nil, "", false, errDocumentSettings
	}
	if t := stream.TLSSettings; t != nil {
		if t.ECHConfigList, err = echConfigList(t.ECHConfigList, cmp.Or(t.ServerName, host)); err != nil {
			return nil, "", false, err
		}
	}
	addr, err := resolve(host)
	if err != nil {
		return nil, "", false, err
	}
	if protocol == "vless" {
		if err := requireVLESSSecurity(addr, stream.Security != "" || textOf(settings, "encryption") != vlessencryption.None); err != nil {
			return nil, "", false, err
		}
	}
	if addr != host {
		if stream.TLSSettings != nil && stream.TLSSettings.ServerName == "" {
			stream.TLSSettings.ServerName = host
		}
		if stream.REALITYSettings != nil && stream.REALITYSettings.ServerName == "" {
			stream.REALITYSettings.ServerName = host
		}
		if stream.Security == "" {
			switch network := *stream.Network; {
			case network == "websocket" && stream.WSSettings == nil:
				stream.WSSettings = &xrayConf.WebSocketConfig{}
			case network == "xhttp" && stream.XHTTPSettings == nil:
				stream.XHTTPSettings = &xrayConf.SplitHTTPConfig{}
			case network == "httpupgrade" && stream.HTTPUPGRADESettings == nil:
				stream.HTTPUPGRADESettings = &xrayConf.HttpUpgradeConfig{}
			}
			if ws := stream.WSSettings; ws != nil && ws.Host == "" {
				ws.Host = host
				for k, v := range ws.Headers {
					if strings.EqualFold(k, "host") {
						ws.Host = v
					}
				}
			}
			if xh := stream.XHTTPSettings; xh != nil && xh.Host == "" {
				xh.Host = host
			}
			if up := stream.HTTPUPGRADESettings; up != nil && up.Host == "" {
				up.Host = host
			}
		}
	}
	take(settings, "address")
	settings["address"] = addr
	raw, _ := json.Marshal(settings)
	wire := json.RawMessage(raw)
	ob := &xrayConf.OutboundDetourConfig{Protocol: protocol, Settings: &wire, StreamSetting: stream, Tag: tag}
	if err := boundHandshake(stream); err != nil {
		return nil, "", false, errDocumentSettings
	}
	if _, err := ob.Build(); err != nil {
		return nil, "", false, errDocumentSettings
	}
	return ob, host, vision, nil
}

// Xray writes endpoints and prefixes as lines in the WireGuard device
// configuration. Only parsed addresses and prefixes may reach it.
func wireGuardDocument(settings fields, tag string, s *xrayConf.StreamConfig, resolve dialResolver) (*xrayConf.OutboundDetourConfig, string, bool, error) {
	if *s.Network != "tcp" || s.Security != "" {
		return nil, "", false, errDocumentSettings
	}
	for _, name := range []string{"isClient", "noKernelTun", "remoteDNS"} {
		take(settings, name)
	}
	raw, _ := json.Marshal(settings)
	wg := xrayConf.WireGuardConfig{IsClient: true, NoKernelTun: true}
	if json.Unmarshal(raw, &wg) != nil || len(wg.Peers) != 1 || wg.Peers[0] == nil || wg.MTU != 0 && (wg.MTU < 576 || wg.MTU > 9000) {
		return nil, "", false, errDocumentSettings
	}
	peer := wg.Peers[0]
	if peer.KeepAlive > 65535 || peer.AllowedIPs != nil && len(peer.AllowedIPs) == 0 || wg.Address != nil && len(wg.Address) == 0 {
		return nil, "", false, errDocumentSettings
	}
	for _, addr := range wg.Address {
		if _, err := netip.ParsePrefix(addr); err != nil && net.ParseIP(addr) == nil {
			return nil, "", false, errDocumentSettings
		}
	}
	for _, ip := range peer.AllowedIPs {
		if _, err := netip.ParsePrefix(ip); err != nil {
			return nil, "", false, errDocumentSettings
		}
	}
	for i, key := range []string{wg.SecretKey, peer.PublicKey, peer.PreSharedKey} {
		if i == 2 && key == "" {
			continue
		}
		if k, err := xrayConf.ParseWireGuardKey(key); err != nil || len(k) != 64 {
			return nil, "", false, errDocumentSettings
		}
	}
	host, port, err := net.SplitHostPort(peer.Endpoint)
	host = documentHost(host)
	p, perr := strconv.ParseUint(port, 10, 16)
	if err != nil || host == "" || perr != nil || p == 0 {
		return nil, "", false, errDocumentSettings
	}
	addr, err := resolve(host)
	if err != nil {
		return nil, "", false, err
	}
	peer.Endpoint = net.JoinHostPort(addr, port)
	strategy := tunnelLookups(&wg)
	if strategy == "" {
		return nil, "", false, errDocumentSettings
	}
	raw, _ = json.Marshal(wg)
	wire := json.RawMessage(raw)
	// The session looks destinations up, not the device through its tunnel.
	ob := &xrayConf.OutboundDetourConfig{Protocol: "wireguard", Tag: tag, Settings: &wire, StreamSetting: s, TargetStrategy: strategy}
	if _, err := ob.Build(); err != nil {
		return nil, "", false, errDocumentSettings
	}
	return ob, host, false, nil
}

// tunnelLookups has a name looked up only in the families the tunnel has both an
// address of its own and a route for, "" without one. It also names the resolver
// a server behind this one is looked up at, through the tunnel.
func tunnelLookups(wg *xrayConf.WireGuardConfig) string {
	families := func(list []string) (v4, v6 bool) {
		for _, text := range list {
			address, _, _ := strings.Cut(text, "/")
			ip, _ := netip.ParseAddr(address)
			v4, v6 = v4 || ip.Is4(), v6 || ip.Is6()
		}
		return v4 || list == nil, v6 || list == nil
	}
	own4, own6 := families(wg.Address)
	routed4, routed6 := families(wg.Peers[0].AllowedIPs)
	v4, v6 := own4 && routed4, own6 && routed6
	if v4 {
		wg.DNS = append(wg.DNS, dnsconfig.DefaultResolver)
	}
	if v6 {
		wg.DNS = append(wg.DNS, dnsconfig.DefaultResolverIPv6)
	}
	switch {
	case v4 && v6:
		return "ForceIPv4v6"
	case v4:
		return onlyIPv4
	case v6:
		return onlyIPv6
	}
	return ""
}

// documentStream reads a server's stream, or an XHTTP download's for the protocol
// "". Only the active transport and security are judged and reach Xray, which
// otherwise builds every block, even those a client will never dial.
func documentStream(value any, protocol string) (*xrayConf.StreamConfig, error) {
	m, ok := value.(fields)
	if !ok && value != nil {
		return nil, errDocumentSettings
	}
	name := get(m, "method")
	if name == nil {
		name = get(m, "network")
	}
	if name == nil {
		name = "tcp"
	}
	network, _ := name.(string)
	network = strings.ToLower(network)
	switch network {
	case "tcp", "raw":
		network = "tcp"
	case "ws", "websocket":
		network = "websocket"
	case "xhttp", "splithttp":
		network = "xhttp"
	case "mkcp", "kcp":
		network = "kcp"
	case "httpupgrade", "grpc", "hysteria":
	default:
		return nil, linkverdict.New(linkverdict.Unsupported, "unsupported Xray transport")
	}
	security, ok := get(m, "security").(string)
	if !ok && get(m, "security") != nil {
		return nil, errDocumentSettings
	}
	security = strings.ToLower(security)
	accepted := fields{"network": network, "security": security, "sockopt": get(m, "sockopt")}
	switch security {
	case "", "none":
		accepted["security"] = ""
	case "tls", "reality":
		accepted[security+"Settings"] = get(m, security+"settings")
	default:
		return nil, linkverdict.New(linkverdict.Unsupported, "unsupported Xray security")
	}
	download := protocol == ""
	if download {
		if network != "xhttp" || documentHost(textOf(m, "address")) == "" {
			return nil, errDocumentSettings
		}
		accepted["address"] = documentHost(textOf(m, "address"))
		accepted["port"] = get(m, "port")
	}
	if network == "tcp" {
		accepted["tcpSettings"] = get(m, "tcpsettings")
		if raw := get(m, "rawsettings"); raw != nil {
			accepted["tcpSettings"] = raw
		}
	} else if network == "websocket" {
		accepted["wsSettings"] = get(m, "wssettings")
	} else if network != "xhttp" {
		accepted[network+"Settings"] = get(m, network+"settings")
	}
	for _, socket := range []fields{object(m, "sockopt"), object(object(m, "tlssettings"), "echsockopt")} {
		for _, k := range []string{"interface", "mark", "tproxy", "customSockopt", "domainStrategy", "addressPortStrategy", "happyEyeballs", "acceptProxyProtocol", "trustedXForwardedFor", "penetrate"} {
			take(socket, k)
		}
	}
	tls := object(m, "tlssettings")
	take(tls, "masterKeyLog")
	take(tls, "echServerKeys")
	reality := object(m, "realitysettings")
	take(reality, "masterKeyLog")
	take(reality, "show")
	if security == "reality" && (take(reality, "dest") != nil || take(reality, "target") != nil) {
		return nil, linkverdict.New(linkverdict.Unsafe, "REALITY server settings are not allowed")
	}
	raw, _ := json.Marshal(accepted)
	s := new(xrayConf.StreamConfig)
	if json.Unmarshal(raw, s) != nil || download && s.Port == 0 {
		return nil, errDocumentSettings
	}
	if tcp := s.TCPSettings; tcp != nil && len(tcp.HeaderConfig) > 0 && !requestFits(tcp.HeaderConfig) {
		return nil, linkverdict.New(linkverdict.Invalid, "invalid or oversized Xray HTTP header")
	}
	if g := s.GRPCSettings; g != nil {
		g.InitialWindowsSize = min(g.InitialWindowsSize, maxGRPCWindow)
	}
	if s.Security == "tls" && s.TLSSettings == nil {
		s.TLSSettings = &xrayConf.TLSConfig{}
	}
	if t := s.TLSSettings; t != nil {
		// Xray refuses the option outright. A pin answers for the certificate.
		if t.AllowInsecure && strings.TrimSpace(t.PinnedPeerCertSha256) == "" {
			return nil, linkverdict.New(linkverdict.Unsafe, "skipping certificate verification is not supported; pin the certificate")
		}
		t.AllowInsecure = false
		if err := checkXHTTPTLS(t); err != nil {
			return nil, err
		}
		for _, cert := range t.Certs {
			cert.OcspStapling = 0
			cert.BuildChain = false
		}
	}
	if network == "xhttp" {
		xh := get(m, "xhttpsettings")
		if xh == nil {
			xh = get(m, "splithttpsettings")
		}
		cfg, err := documentXHTTP(xh, download)
		if err != nil {
			return nil, err
		}
		s.XHTTPSettings = cfg
	}
	if err := documentMasks(s, get(m, "finalmask"), protocol); err != nil {
		return nil, err
	}
	if !download {
		keepAlive(s)
	}
	if err := checkFingerprint(s); err != nil {
		return nil, err
	}
	return s, nil
}

func documentMasks(s *xrayConf.StreamConfig, value any, protocol string) error {
	var raw json.RawMessage
	if value != nil {
		raw, _ = json.Marshal(value)
	}
	if *s.Network == hysteriaTransport {
		if s.Security != "tls" || s.HysteriaSettings == nil {
			return errDocumentSettings
		}
		s.HysteriaSettings.Masquerade = xrayConf.Masquerade{}
		l, err := hysterialink.ReadFinalMask(0, string(raw))
		if err != nil {
			return err
		}
		s.FinalMask, err = hysteria2Mask(l)
		return err
	}
	read := func() (mask *xrayConf.FinalMask, err error) {
		if raw != nil {
			mask, err = readFinalMask(raw)
		}
		return mask, err
	}
	var err error
	if s.FinalMask, err = read(); err != nil {
		return err
	}
	if protocol == "wireguard" {
		leaveOutUnused(s.FinalMask, true)
		if s.FinalMask != nil {
			s.FinalMask.QuicParams = nil
		}
		return checkFinalMask(s.FinalMask)
	}
	if *s.Network == "kcp" {
		if s.KCPSettings == nil {
			s.KCPSettings = &xrayConf.KCPConfig{}
		}
		if err := legacyKCP(s); err != nil {
			return err
		}
	}
	if err := settleMasks(s); err != nil || protocol != "shadowsocks" {
		return err
	}
	own, err := read()
	if err != nil {
		return err
	}
	return maskOwnDatagrams(s, own)
}

func documentXHTTP(value any, download bool) (*xrayConf.SplitHTTPConfig, error) {
	m, ok := value.(fields)
	if !ok && value != nil {
		return nil, errDocumentSettings
	}
	if extra := take(m, "extra"); extra != nil {
		inner, ok := extra.(fields)
		if !ok {
			return nil, errDocumentSettings
		}
		for _, key := range []string{"host", "path", "mode"} {
			take(inner, key)
			inner[key] = get(m, key)
		}
		take(inner, "extra")
		m = inner
	}
	for _, key := range []string{"Placement", "Key", "Table", "Length"} {
		if v := take(m, "session"+key); v != nil && get(m, "sessionid"+strings.ToLower(key)) == nil {
			m["sessionID"+key] = v
		}
	}
	child := take(m, "downloadSettings")
	raw, _ := json.Marshal(m)
	cfg := new(xrayConf.SplitHTTPConfig)
	if json.Unmarshal(raw, cfg) != nil {
		return nil, errDocumentSettings
	}
	if child != nil {
		if download {
			return nil, linkverdict.New(linkverdict.Unsupported, "nested XHTTP download")
		}
		stream, err := documentStream(child, "")
		if err != nil {
			return nil, err
		}
		cfg.DownloadSettings = stream
	}
	if err := checkXHTTPBuild(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// legacyKCP turns the header and the seed of older settings into masks.
func legacyKCP(s *xrayConf.StreamConfig) error {
	k := s.KCPSettings
	if k.HeaderConfig == nil && k.Seed == nil {
		return nil
	}
	var h struct{ Type, Domain string }
	if k.HeaderConfig != nil && json.Unmarshal(k.HeaderConfig, &h) != nil {
		return errDocumentSettings
	}
	var seed string
	if k.Seed != nil {
		seed = *k.Seed
	}
	k.HeaderConfig, k.Seed = nil, nil
	var err error
	s.FinalMask, err = legacyKCPMasks(s.FinalMask, seed, h.Type, h.Domain)
	return err
}
