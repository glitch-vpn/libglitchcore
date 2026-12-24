// Package xrayconfig builds Xray configs from vless://|vmess://|ss://|trojan:// links
// and socks and http proxy links.
// Multiple links -> balancer + Observatory (every balancing strategy requires it).
package xrayconfig

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/infra/conf/cfgcommon/duration"

	"github.com/glitch-vpn/libglitchcore/internal/vmesslink"

	xrayConf "github.com/xtls/xray-core/infra/conf"

	"github.com/glitch-vpn/libglitchcore/internal/awgconfig"
	"github.com/glitch-vpn/libglitchcore/internal/documentlink"
	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/glitch-vpn/libglitchcore/internal/proxylink"
	"github.com/glitch-vpn/libglitchcore/internal/sharelink"
	"github.com/glitch-vpn/libglitchcore/internal/vlessencryption"
	"github.com/glitch-vpn/libglitchcore/internal/xhttplink"
)

const (
	OutboundTag = "proxy"
	// Per-server tags "proxy-0","proxy-1",...; xray matches balancer and
	// observatory selectors by tag prefix, so this value selects them all.
	proxyTagPrefix = "proxy-"
	balancerTag    = "vpn"
)

const (
	StrategyLeastPing  = "leastping"
	StrategyRandom     = "random"
	StrategyRoundRobin = "roundrobin"
)

const (
	defaultProbeURL         = "https://www.gstatic.com/generate_204"
	defaultProbeIntervalSec = 60
)

// BalancerOptions controls multi-server load balancing; ignored for a single link.
type BalancerOptions struct {
	Strategy         string // "leastping" (default) | "random" | "roundrobin"
	ProbeURL         string
	ProbeIntervalSec int
}

func (o BalancerOptions) normalized() (BalancerOptions, error) {
	s := strings.ToLower(strings.TrimSpace(o.Strategy))
	switch s {
	case "":
		s = StrategyLeastPing
	case StrategyLeastPing, StrategyRandom, StrategyRoundRobin:
	default:
		return o, fmt.Errorf("unknown balancer strategy %q", o.Strategy)
	}
	o.Strategy = s
	if strings.TrimSpace(o.ProbeURL) == "" {
		o.ProbeURL = defaultProbeURL
	}
	if o.ProbeIntervalSec <= 0 {
		o.ProbeIntervalSec = defaultProbeIntervalSec
	}
	return o, nil
}

type BuildResult struct {
	Config          *xrayConf.Config
	OutboundTags    []string // proxy-traffic-carrying tags, summed for stats
	Servers         []string // server hostnames, in link order
	PoolLinks       []string // links that produced OutboundTags, in the same order
	LeftOut         int      // pool links dropped for an unresolvedServerError
	RouteTarget     string   // tag the tun2socks rule routes to
	RouteIsBalancer bool
	VisionTags      map[string]bool // proxy tags whose link uses XTLS Vision flow (mux-incompatible)
	// TrafficTags are the tags stats sum: the pool and every named outbound the
	// client dials itself, so a chain counts once, at its entry hop.
	TrafficTags []string
	ServerDials map[string]ServerDialTarget
	// DownloadServers are the names of the servers XHTTP downloads come from,
	// with whether each proves who it is.
	DownloadServers map[string]bool
}

// Vision flow ↔ TCP mux are mutually exclusive.
func linkHasVision(link string) bool {
	u, err := sharelink.ParseURL(link, "vless")
	if err != nil || !strings.EqualFold(u.Scheme, "vless") {
		return false
	}
	return strings.Contains(strings.ToLower(sharelink.ParseQuery(u.RawQuery).Get("flow")), "vision")
}

// BuildConfig adds no inbound: the TUN path dials in process as AppTrafficTag, and proxy mode adds its own, ProxyInboundTag (ApplyProxyInbound).
func BuildConfig(links []string, opts BalancerOptions, routing RoutingProfile, xrayLogLevel string) (*BuildResult, error) {
	return buildConfig(links, opts, routing, xrayLogLevel, preResolveIPv4)
}

// BuildConfigPreResolvedBy is BuildConfig with the caller's resolver: a name it
// does not resolve is kept for the dial. It is told whether the server has to
// prove who it is, by a certificate that is checked or by a key.
func BuildConfigPreResolvedBy(links []string, opts BalancerOptions, routing RoutingProfile, xrayLogLevel string, lookup func(host string, proves bool) (net.IP, error)) (*BuildResult, error) {
	return buildConfig(links, opts, routing, xrayLogLevel, func(host string, proves bool) (string, error) {
		if net.ParseIP(host) != nil {
			return host, nil
		}
		ip, err := lookup(host, proves)
		if err != nil {
			return host, nil
		}
		return ip.String(), nil
	})
}

func BuildProbeConfig(ctx context.Context, link string) (*BuildResult, error) {
	return buildConfig([]string{link}, BalancerOptions{}, RoutingProfile{}, "none", func(host string, _ bool) (string, error) {
		address, _ := resolveServerIPv4(ctx, host, lookupIPv4)
		return address, ctx.Err()
	})
}

// BuildConfigResolvingAtDial leaves the server's name to each dial. A dial that
// outlives the address it was built with would otherwise reach whatever name a
// tunnel's fake-ip pool hands that address to next.
func BuildConfigResolvingAtDial(link string) (*BuildResult, error) {
	return buildConfig([]string{link}, BalancerOptions{}, RoutingProfile{}, "none", keepHost)
}

// BuildConfigWithManagedServerDials leaves server identities intact and omits
// preResolveIPv4.
func BuildConfigWithManagedServerDials(links []string, opts BalancerOptions, routing RoutingProfile, logLevel string) (*BuildResult, error) {
	return buildConfigMode(links, opts, routing, logLevel, keepHost, true)
}

func buildConfig(links []string, opts BalancerOptions, routing RoutingProfile, xrayLogLevel string, resolve dialResolver) (*BuildResult, error) {
	return buildConfigMode(links, opts, routing, xrayLogLevel, resolve, false)
}

func buildConfigMode(links []string, opts BalancerOptions, routing RoutingProfile, xrayLogLevel string, resolve dialResolver, managed bool) (*BuildResult, error) {
	res, err := buildOutbounds(links, opts, routing, xrayLogLevel, resolve, managed)
	if err != nil {
		return nil, err
	}
	res.noteDownloadServers()
	return res, nil
}

func (res *BuildResult) noteDownloadServers() {
	res.DownloadServers = map[string]bool{}
	for _, ob := range res.Config.OutboundConfigs {
		if ob.StreamSetting == nil || ob.StreamSetting.XHTTPSettings == nil {
			continue
		}
		// Only read here: the settings keep the link's extra as it came.
		settings, err := resolveXHTTPExtra(ob.StreamSetting.XHTTPSettings)
		if err != nil || settings.DownloadSettings == nil {
			continue
		}
		download := settings.DownloadSettings
		if download.Address == nil || !download.Address.Family().IsDomain() {
			continue
		}
		proves := download.Security != "" && !strings.EqualFold(download.Security, "none")
		name := download.Address.Domain()
		before, known := res.DownloadServers[name]
		res.DownloadServers[name] = proves && (before || !known)
	}
}

func buildOutbounds(links []string, opts BalancerOptions, routing RoutingProfile, xrayLogLevel string, resolve dialResolver, managed bool) (*BuildResult, error) {
	clean := make([]string, 0, len(links))
	for _, l := range links {
		if t := strings.TrimSpace(l); t != "" {
			clean = append(clean, t)
		}
	}
	if len(clean) == 0 {
		return nil, linkverdict.New(linkverdict.Malformed, "no links provided")
	}

	cfg := &xrayConf.Config{
		LogConfig: &xrayConf.LogConfig{
			LogLevel:  xrayLogLevel,
			AccessLog: "",
			ErrorLog:  "",
			DNSLog:    false,
		},
	}
	res := &BuildResult{Config: cfg, VisionTags: map[string]bool{}}
	if managed {
		res.ServerDials = make(map[string]ServerDialTarget)
	}

	if len(clean) == 1 {
		ob, server, err := outboundFromLink(clean[0], OutboundTag, resolve)
		if err != nil {
			return nil, err
		}
		res.recordServerDial(ob, clean[0], server, "")
		cfg.OutboundConfigs = []xrayConf.OutboundDetourConfig{*ob}
		res.OutboundTags = []string{OutboundTag}
		res.Servers = []string{server}
		res.PoolLinks = clean
		if linkHasVision(clean[0]) {
			res.VisionTags[OutboundTag] = true
		}
		res.RouteTarget = OutboundTag
		named, err := res.addNamed(cfg, routing, opts, resolve)
		if err != nil {
			return nil, err
		}
		applyRouting(routing, cfg, OutboundTag, false, named)
		return res, nil
	}

	o, err := opts.normalized()
	if err != nil {
		return nil, err
	}

	var firstLeftOut error
	for i, link := range clean {
		tag := fmt.Sprintf("%s%d", proxyTagPrefix, i)
		ob, server, berr := outboundFromLink(link, tag, resolve)
		if berr != nil {
			berr = fmt.Errorf("link %d: %w", i, berr)
			var unresolved unresolvedServerError
			if managed || !errors.As(berr, &unresolved) {
				return nil, berr
			}
			if firstLeftOut == nil {
				firstLeftOut = berr
			}
			res.LeftOut++
			continue
		}
		res.recordServerDial(ob, link, server, "")
		cfg.OutboundConfigs = append(cfg.OutboundConfigs, *ob)
		res.OutboundTags = append(res.OutboundTags, tag)
		res.Servers = append(res.Servers, server)
		res.PoolLinks = append(res.PoolLinks, link)
		if linkHasVision(link) {
			res.VisionTags[tag] = true
		}
	}
	if len(res.OutboundTags) == 0 {
		return nil, firstLeftOut
	}

	cfg.RouterConfig = &xrayConf.RouterConfig{
		Balancers: []*xrayConf.BalancingRule{{
			Tag:         balancerTag,
			Selectors:   xrayConf.StringList{proxyTagPrefix},
			Strategy:    xrayConf.StrategyConfig{Type: o.Strategy},
			FallbackTag: res.OutboundTags[0],
		}},
	}
	// Mandatory: core.New rejects the config without it; also feeds leastping latency.
	cfg.Observatory = &xrayConf.ObservatoryConfig{
		SubjectSelector:   []string{proxyTagPrefix},
		ProbeURL:          o.ProbeURL,
		ProbeInterval:     duration.Duration(time.Duration(o.ProbeIntervalSec) * time.Second),
		EnableConcurrency: true,
	}
	res.RouteTarget = balancerTag
	res.RouteIsBalancer = true
	named, err := res.addNamed(cfg, routing, opts, resolve)
	if err != nil {
		return nil, err
	}
	applyRouting(routing, cfg, balancerTag, true, named)
	return res, nil
}

// outboundFromLink also returns the server host.
func outboundFromLink(link, tag string, resolve dialResolver) (*xrayConf.OutboundDetourConfig, string, error) {
	if documentlink.Scheme(strings.TrimSpace(link)) != "" {
		return nil, "", linkverdict.UnsupportedDocument()
	}
	// Dispatch by scheme alone so these parsers handle broken separators and base64 that url.Parse would misread.
	if prefix, _, ok := strings.Cut(strings.TrimSpace(link), ":"); ok {
		switch {
		case strings.ToLower(prefix) == vmesslink.Scheme:
			return outboundFromVMess(link, tag, resolve)
		case proxylink.ProtocolForScheme(prefix) != "":
			return outboundFromProxy(link, tag, resolve)
		case strings.EqualFold(prefix, "ss"):
			return outboundFromSS(link, tag, resolve)
		}
	}
	// A name with a bad escape costs no server.
	beforeName, _, _ := strings.Cut(link, "#")
	u, err := url.Parse(beforeName)
	var scheme string
	if err == nil {
		scheme = u.Scheme
	} else if prefix, rest, ok := strings.Cut(link, ":"); ok && strings.HasPrefix(rest, "//") {
		// An unrelated protocol can use syntax url.Parse rejects, such as a port list.
		if prefixURL, _ := url.Parse(prefix + ":"); prefixURL != nil {
			scheme = prefixURL.Scheme
		}
	}

	var build func(*url.URL, string, dialResolver) (*xrayConf.OutboundDetourConfig, string, error)
	switch scheme {
	case "vless":
		build = outboundFromVLESS
	case "trojan":
		build = outboundFromTrojan
	case "":
		if !awgconfig.HasInterfaceSection(link) {
			break
		}
		fallthrough
	default:
		return nil, "", linkverdict.New(linkverdict.Protocol, "link protocol is not supported by xray")
	}
	if err != nil {
		return nil, "", linkverdict.Wrap(linkverdict.Malformed, "malformed share link", logfmt.WithoutURL(err))
	}
	if build == nil {
		return nil, "", linkverdict.New(linkverdict.Malformed, "share link has no scheme")
	}
	return build(u, tag, resolve)
}

func outboundFromVLESS(u *url.URL, tag string, resolve dialResolver) (*xrayConf.OutboundDetourConfig, string, error) {
	// vless://<uuid>@host:port?type=ws&security=tls&path=/xxx&host=example.com&sni=example.com&alpn=h2,http/1.1&fp=chrome
	userID := ""
	if u.User != nil {
		userID = u.User.Username()
	}
	host := u.Hostname()
	portStr := u.Port()
	port := uint16(0)
	if p, err := strconv.Atoi(portStr); err == nil && p > 0 && p <= 65535 {
		port = uint16(p)
	}
	if userID == "" || host == "" || port == 0 {
		return nil, "", linkverdict.New(linkverdict.Malformed, "missing user ID, server host or port for VLESS")
	}

	q := sharelink.ParseQuery(u.RawQuery)
	stream, gap, err := buildStreamSettings(host, q)
	if err != nil {
		return nil, "", fmt.Errorf("vless: %w", err)
	}
	encryption, err := vlessencryption.Normalize(q.Get("encryption"))
	if err != nil {
		return nil, "", linkverdict.Wrap(linkverdict.Invalid, "invalid VLESS encryption", err)
	}
	secured := stream.Security != "" || encryption != vlessencryption.None
	addrForDial, err := resolve(host, secured)
	if err != nil {
		return nil, "", err
	}
	if err := requireVLESSSecurity(addrForDial, secured); err != nil {
		return nil, "", err
	}
	if gap != nil {
		return nil, "", fmt.Errorf("vless: %w", gap)
	}
	flow := strings.TrimSpace(q.Get("flow"))
	if (flow == "xtls-rprx-vision" || flow == "xtls-rprx-vision-udp443") && encryption == vlessencryption.None &&
		(*stream.Network != "tcp" || stream.Security == "") {
		return nil, "", linkverdict.New(linkverdict.Unsupported, "without VLESS encryption, VLESS Vision requires TLS or REALITY directly over TCP")
	}
	vlessSettings := &xrayConf.VLessOutboundConfig{
		Address:    &xrayConf.Address{Address: xrayNet.ParseAddress(addrForDial)},
		Port:       port,
		Id:         userID,
		Flow:       flow,
		Encryption: encryption,
	}
	settingsBytes, _ := json.Marshal(vlessSettings)
	settingsRaw := json.RawMessage(settingsBytes)

	ob := &xrayConf.OutboundDetourConfig{
		Protocol:      "vless",
		Tag:           tag,
		Settings:      &settingsRaw,
		StreamSetting: stream,
	}
	return ob, host, nil
}

// buildStreamSettings maps the transport (type=) and security (security=) query
// params VLESS, Trojan and VMess links share into an xray StreamConfig. A value
// it does not map fails the link: run as plain TCP or without TLS, it would
// connect to nothing the server speaks, or in the clear.
//
// A transport or header xray lacks comes back as gap, not as err, and the
// build goes on: the caller runs every safety check on the link first and
// returns the gap only after them, so a link refused for its safety never
// reads as one another engine could carry.
func buildStreamSettings(host string, q url.Values) (stream *xrayConf.StreamConfig, gap, err error) {
	stream = &xrayConf.StreamConfig{}
	switch network := strings.ToLower(strings.TrimSpace(q.Get("type"))); network {
	case "tcp", "raw", "":
		if header := strings.ToLower(q.Get("headerType")); header != "" && header != "none" {
			gap = NotCarriedError{linkverdict.New(linkverdict.Unsupported, "the TCP header type is not supported")}
		}
		proto := xrayConf.TransportProtocol("tcp")
		stream.Network = &proto
	case "ws", "websocket":
		proto := xrayConf.TransportProtocol("websocket")
		stream.Network = &proto
		ws := &xrayConf.WebSocketConfig{Path: q.Get("path")}
		if h := q.Get("host"); h != "" {
			ws.Host = h
		} else {
			ws.Host = host
		}
		// Don't force the Host header: some origins/nginx strip non-standard headers.
		stream.WSSettings = ws
	case "grpc":
		proto := xrayConf.TransportProtocol("grpc")
		stream.Network = &proto
		stream.GRPCSettings = &xrayConf.GRPCConfig{ServiceName: q.Get("serviceName")}
	case "httpupgrade":
		proto := xrayConf.TransportProtocol("httpupgrade")
		stream.Network = &proto
		stream.HTTPUPGRADESettings = &xrayConf.HttpUpgradeConfig{Path: q.Get("path"), Host: q.Get("host")}
	case "xhttp", "splithttp":
		proto := xrayConf.TransportProtocol("xhttp")
		stream.Network = &proto
		xhttp := &xrayConf.SplitHTTPConfig{
			Path: q.Get("path"),
			Mode: q.Get("mode"), // "packet-up", "stream-up", "auto"
		}
		extra, _, err := xhttplink.ParseExtra(q.Get("extra"))
		if err != nil {
			return nil, nil, linkverdict.Wrap(linkverdict.Invalid, "invalid xhttp extra settings", err)
		}
		xhttp.Extra = extra
		if h := q.Get("host"); h != "" {
			xhttp.Host = h
		} else {
			xhttp.Host = host
		}
		if checkXHTTPBuild(xhttp) != nil {
			xhttp.Extra = leaveOutSocketChoices(extra)
			if err := checkXHTTPBuild(xhttp); err != nil {
				return nil, nil, err
			}
		}
		stream.XHTTPSettings = xhttp
	default:
		gap = NotCarriedError{linkverdict.New(linkverdict.Unsupported, "link transport is not supported")}
	}

	switch security := strings.ToLower(strings.TrimSpace(q.Get("security"))); security {
	case "", "none":
	case "tls":
		stream.Security = "tls"
		tls := &xrayConf.TLSConfig{}
		sni := q.Get("sni")
		if sni != "" {
			tls.ServerName = sni
		}
		if tls.ServerName == "" {
			if stream.WSSettings != nil && stream.WSSettings.Host != "" {
				tls.ServerName = stream.WSSettings.Host
			} else if h := q.Get("host"); h != "" {
				tls.ServerName = h
			} else {
				tls.ServerName = host
			}
		}
		if alpn := q.Get("alpn"); alpn != "" {
			lst := xrayConf.StringList(strings.Split(alpn, ","))
			stream.TLSSettings = tls
			tls.ALPN = &lst
		} else {
			stream.TLSSettings = tls
		}
		if fp := q.Get("fp"); fp != "" {
			tls.Fingerprint = fp
		}
		// xray refuses allowInsecure outright since 2026-06-01.
		if sharelink.SkipsVerification(q) {
			return nil, nil, linkverdict.New(linkverdict.Unsafe, "skipping certificate verification is not supported; pin the certificate with pcs")
		}
		pin, err := certificatePin(q.Get("pcs"))
		if err != nil {
			return nil, nil, err
		}
		tls.PinnedPeerCertSha256 = pin
		tls.VerifyPeerCertByName = strings.TrimSpace(q.Get("vcn"))
		if tls.ServerName == "" {
			if h := q.Get("host"); h != "" {
				tls.ServerName = h
			}
		}
	case "reality":
		stream.Security = "reality"
		r := &xrayConf.REALITYConfig{}
		if sni := q.Get("sni"); sni != "" {
			r.ServerName = sni
		}
		if pbk := q.Get("pbk"); pbk != "" {
			r.PublicKey = pbk
		}
		if strings.TrimSpace(r.PublicKey) == "" {
			return nil, nil, linkverdict.New(linkverdict.Invalid, "missing public key for REALITY")
		}
		if sid := q.Get("sid"); sid != "" {
			r.ShortId = sid
		}
		if spx := q.Get("spx"); spx != "" {
			if _, err := url.Parse(spx); err != nil || !strings.HasPrefix(spx, "/") {
				return nil, nil, linkverdict.New(linkverdict.Invalid, "invalid REALITY spider path")
			}
			r.SpiderX = spx
		}
		if fp := q.Get("fp"); fp != "" {
			r.Fingerprint = fp
		}
		stream.REALITYSettings = r
	default:
		return nil, nil, linkverdict.New(linkverdict.Unsupported, "link security is not supported")
	}

	if stream.FinalMask, err = linkFinalMask(q); err != nil {
		return nil, nil, err
	}
	leaveOutUnused(stream.FinalMask, stream.XHTTPSettings != nil && xhttpRunsQUIC(stream))
	if err := checkFinalMask(stream.FinalMask); err != nil {
		return nil, nil, err
	}
	if stream.GRPCSettings != nil && stream.Security == "" && deadlocksPlainGRPC(stream.FinalMask) {
		return nil, nil, linkverdict.New(linkverdict.Unsupported, "a custom header is not supported over gRPC without TLS")
	}

	// TCP keepalive to prevent carrier NAT timeout on idle connections.
	stream.SocketSettings = &xrayConf.SocketConfig{
		TCPKeepAliveInterval: 15,
	}
	return stream, gap, nil
}

// lookupIPv4 is the resolver preResolveIPv4 asks; tests replace it.
var lookupIPv4 = func(ctx context.Context, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip4", host)
}

// preResolveIPv4 returns host's first IPv4 (short DNS timeout) for use as the
// dial address, leaving TLS SNI / WS Host as the original domain. Returns host
// unchanged if it is already an IP or resolution fails.
func preResolveIPv4(host string, _ bool) (string, error) {
	address, _ := resolveServerIPv4(context.Background(), host, lookupIPv4)
	return address, nil
}

func resolveServerIPv4(ctx context.Context, host string, lookup func(context.Context, string) ([]net.IP, error)) (string, error) {
	if net.ParseIP(host) != nil {
		return host, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips, err := lookup(ctx, host)
	if err != nil {
		return host, err
	}
	if len(ips) == 0 {
		return host, errors.New("no IPv4 address")
	}
	return ips[0].String(), nil
}

// outboundFromTrojan parses trojan://password@host:port?security=tls&sni=...
func outboundFromTrojan(u *url.URL, tag string, resolve dialResolver) (*xrayConf.OutboundDetourConfig, string, error) {
	password := ""
	if u.User != nil {
		password = u.User.Username()
	}
	host := u.Hostname()
	// The Trojan link format lets the port be left out, for 443.
	port := uint16(443)
	if u.Port() != "" {
		p, err := strconv.Atoi(u.Port())
		if err != nil || p <= 0 || p > 65535 {
			p = 0
		}
		port = uint16(p)
	}
	if password == "" || host == "" || port == 0 {
		return nil, "", linkverdict.New(linkverdict.Malformed, "missing password, server host or port for Trojan")
	}

	q := sharelink.ParseQuery(u.RawQuery)
	// Trojan runs over TLS or REALITY; any other security= still means TLS.
	s := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if s != "tls" && s != "reality" {
		s = "tls"
	}
	q.Set("security", s)
	stream, gap, err := buildStreamSettings(host, q)
	if err != nil {
		return nil, "", fmt.Errorf("trojan: %w", err)
	}
	if gap != nil {
		return nil, "", fmt.Errorf("trojan: %w", gap)
	}
	addrForDial, err := resolve(host, true)
	if err != nil {
		return nil, "", err
	}

	trojanSettings := &xrayConf.TrojanClientConfig{
		Address:  &xrayConf.Address{Address: xrayNet.ParseAddress(addrForDial)},
		Port:     port,
		Password: password,
	}
	settingsBytes, _ := json.Marshal(trojanSettings)
	settingsRaw := json.RawMessage(settingsBytes)

	ob := &xrayConf.OutboundDetourConfig{
		Protocol:      "trojan",
		Tag:           tag,
		Settings:      &settingsRaw,
		StreamSetting: stream,
	}
	return ob, host, nil
}

func outboundFromSS(link, tag string, resolve dialResolver) (*xrayConf.OutboundDetourConfig, string, error) {
	server, err := sharelink.ParseShadowsocks(link)
	if err != nil {
		return nil, "", err
	}
	method, password, host, port := server.Method, server.Password, server.Host, uint16(server.Port)
	if err := checkSSCipher(method); err != nil {
		return nil, "", err
	}

	ssSettings := &xrayConf.ShadowsocksClientConfig{
		Address:  &xrayConf.Address{Address: xrayNet.ParseAddress(host)},
		Port:     port,
		Cipher:   method,
		Password: password,
	}

	settingsBytes, _ := json.Marshal(ssSettings)
	settingsRaw := json.RawMessage(settingsBytes)

	ob := &xrayConf.OutboundDetourConfig{
		Protocol: "shadowsocks",
		Tag:      tag,
		Settings: &settingsRaw,
		StreamSetting: &xrayConf.StreamConfig{
			SocketSettings: &xrayConf.SocketConfig{
				TCPKeepAliveInterval: 15,
			},
		},
	}
	// The name stays for each dial. The lookup ends a ping whose time ran out.
	if _, err := resolve(host, true); err != nil {
		return nil, "", err
	}
	return ob, host, nil
}

// dialResolver turns a server host into the address its outbound dials. proves
// says that a stranger at a wrong address could not pass for the server.
type dialResolver func(host string, proves bool) (string, error)

// keepHost leaves the name for the hop before to resolve: a later hop of a
// chain is dialled through that hop, so a lookup here would leave outside it.
func keepHost(host string, _ bool) (string, error) { return host, nil }
