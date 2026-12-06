// Package xrayconfig builds Xray configs from vless://|vmess://|ss://|trojan:// links
// and socks and http proxy links.
// Multiple links -> balancer + Observatory (every balancing strategy requires it).
package xrayconfig

import (
	"context"
	"encoding/base64"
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

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/glitch-vpn/libglitchcore/internal/proxylink"
	"github.com/glitch-vpn/libglitchcore/internal/sharelink"
	"github.com/glitch-vpn/libglitchcore/internal/vlessencryption"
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
	DialIPv4s       []string // pre-resolved server IPv4s (route exclusion on Windows)
	Servers         []string // server hostnames, in link order
	RouteTarget     string   // tag the tun2socks rule routes to
	RouteIsBalancer bool
	VisionTags      map[string]bool // proxy tags whose link uses XTLS Vision flow (mux-incompatible)
	// TrafficTags are the tags stats sum: the pool and every named outbound the
	// client dials itself, so a chain counts once, at its entry hop.
	TrafficTags []string
	ServerDials map[string]ServerDialTarget
}

// Vision flow ↔ TCP mux are mutually exclusive.
func linkHasVision(link string) bool {
	u, err := url.Parse(link)
	if err != nil || !strings.EqualFold(u.Scheme, "vless") {
		return false
	}
	return strings.Contains(strings.ToLower(sharelink.ParseQuery(u.RawQuery).Get("flow")), "vision")
}

// BuildConfig adds no inbound: the TUN path dials in process as AppTrafficTag, and proxy mode adds its own, ProxyInboundTag (ApplyProxyInbound).
func BuildConfig(links []string, opts BalancerOptions, routing RoutingProfile, xrayLogLevel string) (*BuildResult, error) {
	return buildConfig(links, opts, routing, xrayLogLevel, preResolveIPv4)
}

// BuildConfigResolvingAtDial leaves the server's name to each dial. A dial that
// outlives the address it was built with would otherwise reach whatever name a
// tunnel's fake-ip pool hands that address to next.
func BuildConfigResolvingAtDial(link string) (*BuildResult, error) {
	res, err := buildConfig([]string{link}, BalancerOptions{}, RoutingProfile{}, "none", keepHost)
	if err != nil {
		return nil, err
	}
	res.DialIPv4s = nil // the server's name is not an address to route around
	return res, nil
}

// BuildConfigWithManagedServerDials leaves server identities intact and omits
// preResolveIPv4 and Windows host route pins.
func BuildConfigWithManagedServerDials(links []string, opts BalancerOptions, routing RoutingProfile, logLevel string) (*BuildResult, error) {
	return buildConfigMode(links, opts, routing, logLevel, keepHost, true)
}

func buildConfig(links []string, opts BalancerOptions, routing RoutingProfile, xrayLogLevel string, resolve dialResolver) (*BuildResult, error) {
	return buildConfigMode(links, opts, routing, xrayLogLevel, resolve, false)
}

func buildConfigMode(links []string, opts BalancerOptions, routing RoutingProfile, xrayLogLevel string, resolve dialResolver, managed bool) (*BuildResult, error) {
	clean := make([]string, 0, len(links))
	for _, l := range links {
		if t := strings.TrimSpace(l); t != "" {
			clean = append(clean, t)
		}
	}
	if len(clean) == 0 {
		return nil, fmt.Errorf("no links provided")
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
		ob, server, dialIP, err := outboundFromLink(clean[0], OutboundTag, resolve)
		if err != nil {
			return nil, err
		}
		res.recordServerDial(ob, clean[0], server, dialIP, routing.DirectInterface, "")
		cfg.OutboundConfigs = []xrayConf.OutboundDetourConfig{*ob}
		res.OutboundTags = []string{OutboundTag}
		res.Servers = []string{server}
		if linkHasVision(clean[0]) {
			res.VisionTags[OutboundTag] = true
		}
		res.RouteTarget = OutboundTag
		named, err := res.addNamed(cfg, routing, opts)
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

	for i, link := range clean {
		tag := fmt.Sprintf("%s%d", proxyTagPrefix, i)
		ob, server, dialIP, berr := outboundFromLink(link, tag, resolve)
		if berr != nil {
			return nil, fmt.Errorf("link %d: %w", i, berr)
		}
		res.recordServerDial(ob, link, server, dialIP, routing.DirectInterface, "")
		cfg.OutboundConfigs = append(cfg.OutboundConfigs, *ob)
		res.OutboundTags = append(res.OutboundTags, tag)
		res.Servers = append(res.Servers, server)
		if linkHasVision(link) {
			res.VisionTags[tag] = true
		}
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
	named, err := res.addNamed(cfg, routing, opts)
	if err != nil {
		return nil, err
	}
	applyRouting(routing, cfg, balancerTag, true, named)
	return res, nil
}

// outboundFromLink also returns the server host and its pre-resolved IPv4 dial address.
func outboundFromLink(link, tag string, resolve dialResolver) (*xrayConf.OutboundDetourConfig, string, string, error) {
	// Most vmess:// links are base64 JSON, which url.Parse would misread.
	if vmesslink.IsLink(link) {
		return outboundFromVMess(link, tag, resolve)
	}
	// A base64 credential may hold a '/', which url.Parse would take for the path.
	if proxylink.IsLink(link) {
		return outboundFromProxy(link, tag, resolve)
	}
	u, err := url.Parse(link)
	if err != nil {
		return nil, "", "", fmt.Errorf("parse link: %w", logfmt.WithoutURL(err))
	}

	switch strings.ToLower(u.Scheme) {
	case "vless":
		return outboundFromVLESS(u, tag, resolve)
	case "ss":
		ob, server, dialIP, perr := outboundFromSS(u, tag, resolve)
		if perr != nil {
			return nil, "", "", perr
		}
		return ob, server, dialIP, nil
	case "trojan":
		ob, server, dialIP, perr := outboundFromTrojan(u, tag, resolve)
		if perr != nil {
			return nil, "", "", perr
		}
		return ob, server, dialIP, nil
	default:
		return nil, "", "", fmt.Errorf("unsupported scheme: %s", u.Scheme)
	}
}

func outboundFromVLESS(u *url.URL, tag string, resolve dialResolver) (*xrayConf.OutboundDetourConfig, string, string, error) {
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
		return nil, "", "", fmt.Errorf("unsupported or invalid vless link")
	}

	q := sharelink.ParseQuery(u.RawQuery)
	stream, gap, err := buildStreamSettings(host, q)
	if err != nil {
		return nil, "", "", fmt.Errorf("vless: %w", err)
	}
	encryption, err := vlessencryption.Normalize(q.Get("encryption"))
	if err != nil {
		return nil, "", "", err
	}
	vlessUser := map[string]string{
		"id":         userID,
		"encryption": encryption,
	}
	if flow := strings.TrimSpace(q.Get("flow")); flow != "" {
		vlessUser["flow"] = flow
	}
	userJSON, _ := json.Marshal(vlessUser)

	addrForDial := resolve(host)
	if err := requireTransportSecurity("vless", addrForDial, stream.Security != "" || encryption != vlessencryption.None); err != nil {
		return nil, "", "", err
	}
	if gap != nil {
		return nil, "", "", fmt.Errorf("vless: %w", gap)
	}
	vnext := &xrayConf.VLessOutboundVnext{
		Address: &xrayConf.Address{Address: xrayNet.ParseAddress(addrForDial)},
		Port:    port,
		Users:   []json.RawMessage{json.RawMessage(userJSON)},
	}
	vlessSettings := &xrayConf.VLessOutboundConfig{Vnext: []*xrayConf.VLessOutboundVnext{vnext}}
	settingsBytes, _ := json.Marshal(vlessSettings)
	settingsRaw := json.RawMessage(settingsBytes)

	ob := &xrayConf.OutboundDetourConfig{
		Protocol:      "vless",
		Tag:           tag,
		Settings:      &settingsRaw,
		StreamSetting: stream,
	}
	return ob, host, addrForDial, nil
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
			gap = NotCarriedError{fmt.Errorf("tcp header %q is not supported", header)}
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
		if extra := strings.TrimSpace(q.Get("extra")); extra != "" {
			parsed, perr := parseXHTTPExtra(extra)
			if perr != nil {
				return nil, nil, perr
			}
			if err := validateXHTTPDownload(parsed); err != nil {
				return nil, nil, err
			}
			xhttp.Extra = parsed
		}
		if h := q.Get("host"); h != "" {
			xhttp.Host = h
		} else {
			xhttp.Host = host
		}
		stream.XHTTPSettings = xhttp
	default:
		gap = NotCarriedError{fmt.Errorf("transport %q is not supported", network)}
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
			return nil, nil, fmt.Errorf("skipping certificate verification is not supported; pin the certificate with pcs")
		}
		tls.PinnedPeerCertSha256 = strings.TrimSpace(q.Get("pcs"))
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
		if sid := q.Get("sid"); sid != "" {
			r.ShortId = sid
		}
		if spx := q.Get("spx"); spx != "" {
			r.SpiderX = spx
		}
		if fp := q.Get("fp"); fp != "" {
			r.Fingerprint = fp
		}
		stream.REALITYSettings = r
	default:
		return nil, nil, fmt.Errorf("security %q is not supported", security)
	}

	// TCP keepalive to prevent carrier NAT timeout on idle connections.
	stream.SocketSettings = &xrayConf.SocketConfig{
		TCPKeepAliveInterval: 15,
	}
	return stream, gap, nil
}

func parseXHTTPExtra(raw string) (json.RawMessage, error) {
	if json.Valid([]byte(raw)) {
		return json.RawMessage(raw), nil
	}
	if decoded, err := url.QueryUnescape(raw); err == nil && json.Valid([]byte(decoded)) {
		return json.RawMessage(decoded), nil
	}
	return nil, fmt.Errorf("invalid xhttp extra JSON")
}

type xhttpDownloadEndpoint struct {
	Address *xhttpDownloadAddress       `json:"address"`
	Port    uint16                      `json:"port"`
	Method  *xrayConf.TransportProtocol `json:"method"`
	Network *xrayConf.TransportProtocol `json:"network"`
}

func (d *xhttpDownloadEndpoint) validate() error {
	if d.Address == nil || strings.TrimSpace(d.Address.String()) == "" {
		return errors.New("xhttp download settings require an address")
	}
	if d.Port == 0 {
		return errors.New("xhttp download settings require a port")
	}
	network := d.Network
	if d.Method != nil {
		network = d.Method
	}
	if network != nil {
		switch strings.ToLower(string(*network)) {
		case "xhttp", "splithttp":
			return nil
		}
	}
	return errors.New("xhttp download settings require an xhttp transport")
}

func validateXHTTPDownload(extra json.RawMessage) error {
	var config xhttpExtraConfig
	if err := decodeXHTTPExtra(extra, &config); err != nil {
		return err
	}
	if config.DownloadSettings != nil {
		if err := config.DownloadSettings.validate(); err != nil {
			return err
		}
		return config.DownloadSettings.validateEnvironment()
	}
	return nil
}

type xhttpDownloadAddress struct{ xrayConf.Address }

func (a *xhttpDownloadAddress) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	if strings.HasPrefix(value, "env:") {
		return errXHTTPAddressEnv
	}
	return a.Address.UnmarshalJSON(data)
}

// lookupIPv4 is the resolver preResolveIPv4 asks; tests replace it.
var lookupIPv4 = func(ctx context.Context, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip4", host)
}

// preResolveIPv4 returns host's first IPv4 (short DNS timeout) for use as the
// dial address, leaving TLS SNI / WS Host as the original domain. Returns host
// unchanged if it is already an IP or resolution fails.
func preResolveIPv4(host string) string {
	if net.ParseIP(host) != nil {
		return host
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if ips, err := lookupIPv4(ctx, host); err == nil && len(ips) > 0 {
		return ips[0].String()
	}
	return host
}

// outboundFromTrojan parses trojan://password@host:port?security=tls&sni=...
func outboundFromTrojan(u *url.URL, tag string, resolve dialResolver) (*xrayConf.OutboundDetourConfig, string, string, error) {
	password := ""
	if u.User != nil {
		password = u.User.Username()
	}
	host := u.Hostname()
	port := uint16(0)
	if p, err := strconv.Atoi(u.Port()); err == nil && p > 0 && p <= 65535 {
		port = uint16(p)
	}
	if password == "" || host == "" || port == 0 {
		return nil, "", "", fmt.Errorf("incomplete trojan link")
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
		return nil, "", "", fmt.Errorf("trojan: %w", err)
	}
	if gap != nil {
		return nil, "", "", fmt.Errorf("trojan: %w", gap)
	}
	addrForDial := resolve(host)

	// Flow removed in xray-core for Trojan - leave unset.
	trojanSettings := &xrayConf.TrojanClientConfig{
		Servers: []*xrayConf.TrojanServerTarget{{
			Address:  &xrayConf.Address{Address: xrayNet.ParseAddress(addrForDial)},
			Port:     port,
			Password: password,
		}},
	}
	settingsBytes, _ := json.Marshal(trojanSettings)
	settingsRaw := json.RawMessage(settingsBytes)

	ob := &xrayConf.OutboundDetourConfig{
		Protocol:      "trojan",
		Tag:           tag,
		Settings:      &settingsRaw,
		StreamSetting: stream,
	}
	return ob, host, addrForDial, nil
}

func outboundFromSS(u *url.URL, tag string, resolve dialResolver) (*xrayConf.OutboundDetourConfig, string, string, error) {
	// Takes ss://method:password@host:port, SIP002's
	// ss://BASE64(method:password)@host:port and ss://BASE64(method:password@host:port).
	method := ""
	password := ""
	host := ""
	port := uint16(0)

	if u.User != nil && u.Hostname() != "" && u.Port() != "" {
		method = u.User.Username()
		if pw, ok := u.User.Password(); ok {
			password = pw
		} else if decoded, err := tryDecodeBase64(method); err == nil {
			method, password, _ = strings.Cut(decoded, ":")
		}
		host = u.Hostname()
		if p, err := strconv.Atoi(u.Port()); err == nil && p > 0 && p <= 65535 {
			port = uint16(p)
		}
	} else {
		raw := strings.TrimPrefix(u.String(), "ss://")
		raw = strings.SplitN(raw, "#", 2)[0]
		raw = strings.SplitN(raw, "?", 2)[0]
		decoded, derr := tryDecodeBase64(raw)
		if derr != nil {
			return nil, "", "", fmt.Errorf("invalid ss base64: %w", derr)
		}
		at := strings.LastIndex(decoded, "@")
		if at <= 0 {
			return nil, "", "", fmt.Errorf("invalid ss payload")
		}
		creds := decoded[:at]
		addr := decoded[at+1:]
		col := strings.Index(creds, ":")
		if col <= 0 {
			return nil, "", "", fmt.Errorf("invalid ss creds")
		}
		method = creds[:col]
		password = creds[col+1:]
		h, pstr, serr := net.SplitHostPort(addr)
		if serr != nil {
			return nil, "", "", fmt.Errorf("invalid ss addr")
		}
		host = h
		if p, err := strconv.Atoi(pstr); err == nil && p > 0 && p <= 65535 {
			port = uint16(p)
		}
	}

	if method == "" || password == "" || host == "" || port == 0 {
		return nil, "", "", fmt.Errorf("incomplete ss link")
	}
	if err := checkSSCipher(method); err != nil {
		return nil, "", "", err
	}

	server := &xrayConf.ShadowsocksServerTarget{
		Address:  &xrayConf.Address{Address: xrayNet.ParseAddress(host)},
		Port:     port,
		Cipher:   method,
		Password: password,
	}

	ssSettings := &xrayConf.ShadowsocksClientConfig{Servers: []*xrayConf.ShadowsocksServerTarget{server}}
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
	return ob, host, resolve(host), nil
}

func tryDecodeBase64(s string) (string, error) {
	if decoded, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return string(decoded), nil
	}
	if decoded, err := base64.URLEncoding.DecodeString(padBase64(s)); err == nil {
		return string(decoded), nil
	}
	if decoded, err := base64.StdEncoding.DecodeString(padBase64(s)); err == nil {
		return string(decoded), nil
	}
	return "", fmt.Errorf("unable to decode base64")
}

func padBase64(s string) string {
	if m := len(s) % 4; m != 0 {
		s += strings.Repeat("=", 4-m)
	}
	return s
}

// dialResolver turns a server host into the address its outbound dials.
type dialResolver func(host string) string

// keepHost leaves the name for the hop before to resolve: a later hop of a
// chain is dialled through that hop, so a lookup here would leave outside it.
func keepHost(host string) string { return host }
