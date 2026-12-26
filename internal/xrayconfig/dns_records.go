package xrayconfig

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/apernet/quic-go"
	mdns "github.com/miekg/dns"
	dnsApp "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/geodata"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	xrayCore "github.com/xtls/xray-core/core"
	xdns "github.com/xtls/xray-core/features/dns"
	xrouting "github.com/xtls/xray-core/features/routing"
	routingSession "github.com/xtls/xray-core/features/routing/session"
	xrayConf "github.com/xtls/xray-core/infra/conf"
	"golang.org/x/net/http2"
	"google.golang.org/protobuf/proto"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/instance"
)

const recordDialPrefix = "glitch-dns-record:"

type appAAAAObserverKey struct{}

func WithAppAAAAObserver(ctx context.Context, observe func(netip.Addr, uint32, bool)) context.Context {
	return context.WithValue(ctx, appAAAAObserverKey{}, observe)
}

type recordPolicy struct {
	General, Direct []string
	FakeIP          bool
	DisableIPv6     bool
	Filter          []string
	Hosts           []byte
	DirectAll       bool
	AddressStrategy string
	excluded        geodata.DomainMatcher
	static          *dnsApp.StaticHosts
}

func recordDialMarker(dns dnsconfig.Config, prof RoutingProfile, hosts *xrayConf.HostsWrapper) string {
	options := recordPolicy{
		General:     dns.NormalizedServers(dnsconfig.DefaultResolver),
		Direct:      dns.NormalizedDirectServers(),
		FakeIP:      dns.FakeIP(),
		DisableIPv6: dns.DisableIPv6,
		Filter:      domainMatchers(dns.NormalizedFilter()),
		DirectAll:   prof.ResolvedMode() == ModeDirectAll,
	}
	if tiersHoldIPs(prof.Tiers) {
		options.AddressStrategy, _ = NormalizeDomainStrategy(prof.DomainStrategy)
		if hosts != nil {
			if cfg, err := (&xrayConf.DNSConfig{Hosts: hosts}).Build(); err == nil {
				options.Hosts, _ = proto.Marshal(cfg)
			}
		}
	}
	policy, _ := json.Marshal(options)
	return recordDialPrefix + string(policy)
}

// DialRecordQuery supplies the DNS outbound with an in-process TCP stream.
func DialRecordQuery(ctx context.Context, marker string) (net.Conn, error, bool) {
	raw, ok := strings.CutPrefix(marker, recordDialPrefix)
	if !ok {
		return nil, nil, false
	}
	var policy recordPolicy
	inst := xrayCore.FromContext(ctx)
	if err := json.Unmarshal([]byte(raw), &policy); err != nil || inst == nil {
		return nil, net.ErrClosed, true
	}
	if policy.FakeIP && len(policy.Filter) > 0 {
		rules, err := geodata.ParseDomainRules(policy.Filter, geodata.Domain_Substr)
		if err != nil {
			return nil, err, true
		}
		policy.excluded, err = instance.BuildDomainMatcher(rules)
		if err != nil {
			return nil, err, true
		}
	}
	if len(policy.Hosts) != 0 {
		var cfg dnsApp.Config
		if err := proto.Unmarshal(policy.Hosts, &cfg); err != nil {
			return nil, err, true
		}
		var err error
		policy.static, err = instance.BuildStaticHosts(cfg.StaticHosts)
		if err != nil {
			return nil, err, true
		}
	}
	client, server := net.Pipe()
	go policy.serve(ctx, inst, server)
	return client, nil, true
}

func (p recordPolicy) serve(ctx context.Context, inst *xrayCore.Instance, conn net.Conn) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	stream := &mdns.Conn{Conn: conn}
	for {
		query, err := stream.ReadMsg()
		if err != nil {
			return
		}
		reply := p.answer(ctx, inst, query)
		reply.Compress = true
		if reply.Len() > buf.Size {
			reply.Truncate(buf.Size)
		}
		if err := stream.WriteMsg(reply); err != nil {
			return
		}
	}
}

func (p recordPolicy) answer(ctx context.Context, inst *xrayCore.Instance, query *mdns.Msg) *mdns.Msg {
	if query.Response || len(query.Question) != 1 {
		return new(mdns.Msg).SetRcode(query, mdns.RcodeFormatError)
	}
	q := query.Question[0]
	name := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	route := nameRoute(ctx, inst, name, nil)
	if q.Qtype == mdns.TypeAAAA {
		return p.answerAAAA(ctx, inst, query, name, route)
	}
	if route == blockTag {
		return new(mdns.Msg).SetRcode(query, mdns.RcodeRefused)
	}
	if p.FakeIP && (q.Qtype == mdns.TypeHTTPS || q.Qtype == mdns.TypeSVCB) &&
		(p.excluded == nil || !p.excluded.MatchAny(name)) {
		return new(mdns.Msg).SetReply(query)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if p.AddressStrategy == strategyIPOnDemand ||
		(route == "" && p.AddressStrategy == strategyIPIfNonMatch) {
		// The name alone couldn't establish a direct route. Only ask for the
		// addresses needed by the router through the main exit.
		route = ""
		if ips := p.routingAddresses(ctx, inst, q.Name); len(ips) != 0 {
			route = nameRoute(ctx, inst, name, ips)
			if route == blockTag {
				return new(mdns.Msg).SetRcode(query, mdns.RcodeRefused)
			}
		}
	}
	if isDirectRecordRoute(route) {
		if reply := exchangeRecords(ctx, inst, query, p.Direct, directTag, nil); reply != nil {
			return reply
		}
		if p.DirectAll {
			if reply := exchangeRecords(ctx, inst, query, p.General, directTag, nil); reply != nil {
				return reply
			}
			return new(mdns.Msg).SetRcode(query, mdns.RcodeServerFailure)
		}
	}
	if reply := exchangeRecords(ctx, inst, query, p.General, "", nil); reply != nil {
		return reply
	}
	return new(mdns.Msg).SetRcode(query, mdns.RcodeServerFailure)
}

func isDirectRecordRoute(tag string) bool {
	return tag == directTag || strings.HasPrefix(tag, directTag+"-")
}

type recordRoutingContext struct {
	xrouting.Context
	ips []xnet.IP
}

func (r recordRoutingContext) GetTargetIPs() []xnet.IP { return r.ips }

func nameRoute(ctx context.Context, inst *xrayCore.Instance, name string, ips []xnet.IP) string {
	router := inst.GetFeature(xrouting.RouterType()).(xrouting.Router)
	// Route the name without resolving it or matching the app's DNS port rule.
	ctx = session.ContextWithContent(ctx, &session.Content{SkipDNSResolve: true})
	address := xnet.DomainAddress(name)
	if name == "" && len(ips) > 0 {
		address = xnet.IPAddress(ips[0])
		ctx = session.ContextWithInbound(ctx, &session.Inbound{})
	}
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: xnet.TCPDestination(address, 443)}})
	route, err := router.PickRoute(recordRoutingContext{routingSession.AsRoutingContext(ctx), ips})
	if err == nil {
		return route.GetOutboundTag()
	}
	// A resolving profile may have an address rule before its catch-all.
	return ""
}

func (p recordPolicy) routingAddresses(ctx context.Context, inst *xrayCore.Instance, name string) []xnet.IP {
	var ips []xnet.IP
	if p.static != nil {
		hosts, err := p.static.Lookup(strings.TrimSuffix(name, "."), xdns.IPOption{
			IPv4Enable: true,
			IPv6Enable: !p.DisableIPv6,
		})
		if err != nil {
			return nil
		}
		if len(hosts) == 1 && hosts[0].Family().IsDomain() {
			name = mdns.Fqdn(hosts[0].Domain())
		} else if hosts != nil {
			for _, host := range hosts {
				ips = append(ips, host.IP())
			}
			return ips
		}
	}
	for _, kind := range []uint16{mdns.TypeA, mdns.TypeAAAA} {
		if p.DisableIPv6 && kind == mdns.TypeAAAA {
			break
		}
		query := new(mdns.Msg).SetQuestion(name, kind)
		reply := exchangeRecords(ctx, inst, query, p.General, "", nil)
		if reply == nil || reply.Rcode != mdns.RcodeSuccess && reply.Rcode != mdns.RcodeNameError {
			return nil
		}
		if reply.Rcode == mdns.RcodeSuccess {
			ips = append(ips, dnsconfig.AnswerIPs(name, reply.Answer)...)
		}
	}
	return ips
}

func (p recordPolicy) answerAAAA(ctx context.Context, inst *xrayCore.Instance, req *mdns.Msg, name, route string) *mdns.Msg {
	reply := new(mdns.Msg).SetReply(req)
	reply.Authoritative = true
	reply.RecursionAvailable = true
	client := inst.GetFeature(xdns.ClientType()).(xdns.Client)
	ips, ttl, err := client.LookupIP(name, xdns.IPOption{IPv6Enable: true, FakeEnable: true})
	reply.Rcode = int(xdns.RCodeFromError(err))
	if err != nil && reply.Rcode == mdns.RcodeSuccess && !errors.Is(err, xdns.ErrEmptyResponse) {
		reply.Rcode = mdns.RcodeServerFailure
	}
	for _, ip := range ips {
		if ip.To4() != nil || ip.To16() == nil {
			continue
		}
		if observe, _ := ctx.Value(appAAAAObserverKey{}).(func(netip.Addr, uint32, bool)); observe != nil {
			if addr, ok := netip.AddrFromSlice(ip); ok {
				outbound := route
				if p.AddressStrategy == strategyIPOnDemand || outbound == "" && p.AddressStrategy == strategyIPIfNonMatch {
					outbound = nameRoute(ctx, inst, name, []xnet.IP{ip})
				}
				literal := nameRoute(ctx, inst, "", []xnet.IP{ip})
				observe(addr, ttl, isDirectRecordRoute(outbound) && (literal == "" || isDirectRecordRoute(literal)))
			}
		}
		reply.Answer = append(reply.Answer, &mdns.AAAA{
			Hdr:  mdns.RR_Header{Name: req.Question[0].Name, Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET, Ttl: ttl},
			AAAA: ip,
		})
	}
	return reply
}

// An outbound's strategies for names in one family alone.
const onlyIPv4, onlyIPv6 = "ForceIPv4", "ForceIPv6"

// LookUpThrough finds a name's address as an outbound with that strategy has it
// looked up, asking the resolvers through the outbound itself: the session's own
// lookups go by its balancer, or past the tunnel for a direct name. A resolver on
// the local networks is asked as the session asks it, since the server may not
// reach it.
func LookUpThrough(ctx context.Context, inst *xrayCore.Instance, outboundTag, strategy string, lookup NameLookup, host string) (net.IP, error) {
	kinds := []uint16{mdns.TypeA, mdns.TypeAAAA}
	switch strategy {
	case onlyIPv4:
		kinds = kinds[:1]
	case onlyIPv6:
		kinds = kinds[1:]
	}
	hosts := hostsWithin(lookup.hosts, strategy)
	for _, kind := range kinds {
		query := new(mdns.Msg).SetQuestion(mdns.Fqdn(host), kind)
		for _, server := range lookup.servers {
			if server == dnsconfig.DefaultResolver && strategy == onlyIPv6 {
				server = dnsconfig.DefaultResolverIPv6
			}
			tag := outboundTag
			if _, address, err := parseRecordResolver(server); err == nil && lookup.localDirect && onLocalNetwork(net.ParseIP(address.Hostname())) {
				tag = directTag
			}
			reply := exchangeRecords(ctx, inst, query, []string{server}, tag, hosts)
			if reply == nil {
				continue
			}
			if ips := dnsconfig.AnswerIPs(query.Question[0].Name, reply.Answer); len(ips) > 0 {
				return ips[0], nil
			}
			break
		}
	}
	return nil, xdns.ErrEmptyResponse
}

// exchangeRecords asks through the outbound named, "" for the proxy. hosts give
// the addresses of resolvers known by name.
func exchangeRecords(ctx context.Context, inst *xrayCore.Instance, query *mdns.Msg, servers []string, outboundTag string, hosts map[string][]string) *mdns.Msg {
	for _, server := range servers {
		if ctx.Err() != nil {
			break
		}
		scheme, address, err := parseRecordResolver(server)
		if err != nil {
			continue
		}
		// The upstream link must not inherit the app flow's accounting or detour.
		attempt, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		stop := context.AfterFunc(ctx, cancel)
		reply, err := exchangeRecord(attempt, inst, outboundTag, hosts, scheme, address, query)
		stop()
		cancel()
		if err == nil && answersQuery(reply, query) {
			return reply
		}
	}
	return nil
}

func answersQuery(reply, query *mdns.Msg) bool {
	return reply != nil && reply.Response && reply.Id == query.Id &&
		len(reply.Question) == 1 && strings.EqualFold(reply.Question[0].Name, query.Question[0].Name) &&
		reply.Question[0].Qtype == query.Question[0].Qtype && reply.Question[0].Qclass == query.Question[0].Qclass
}

func parseRecordResolver(server string) (string, *url.URL, error) {
	scheme := dnsconfig.Scheme(server)
	raw := server
	if scheme == "" {
		if net.ParseIP(server) != nil && strings.Contains(server, ":") {
			raw = "[" + server + "]"
		}
		raw = "udp://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", nil, err
	}
	if u.Hostname() == "" || u.User != nil {
		return "", nil, errors.New("invalid DNS resolver address")
	}
	scheme = strings.TrimSuffix(strings.ToLower(u.Scheme), "+local")
	switch scheme {
	case "udp", "tcp", "https", "h2c", "quic":
	default:
		return "", nil, errors.New("unsupported DNS resolver")
	}
	port := u.Port()
	if port == "" {
		port = "53"
		switch scheme {
		case "https", "h2c":
			port = "443"
		case "quic":
			port = "853"
		}
	}
	u.Host = net.JoinHostPort(u.Hostname(), port)
	return scheme, u, nil
}

func exchangeRecord(ctx context.Context, inst *xrayCore.Instance, outboundTag string, hosts map[string][]string, scheme string, address *url.URL, q *mdns.Msg) (*mdns.Msg, error) {
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		port, err := strconv.ParseUint(address.Port(), 10, 16)
		if err != nil || port == 0 || addr != address.Host {
			return nil, errors.New("invalid DNS target")
		}
		host := xnet.ParseAddress(address.Hostname())
		if known := hosts[address.Hostname()]; len(known) > 0 {
			host = xnet.ParseAddress(known[0])
		}
		target := xnet.TCPDestination(host, xnet.Port(port))
		if network == "udp" {
			target.Network = xnet.Network_UDP
		}
		// A resolver address must never be routed by the app's tiers or sniffed.
		ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: ExitEchoTag})
		ctx = session.ContextWithContent(ctx, &session.Content{SkipDNSResolve: true})
		ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{}})
		if outboundTag != "" {
			ctx = session.SetForcedOutboundTagToContext(ctx, outboundTag)
		}
		return xrayCore.Dial(ctx, inst, target)
	}
	return exchangeRecordOver(ctx, dial, scheme, address, q)
}

func exchangeRecordOver(ctx context.Context, dial resolverDial, scheme string, address *url.URL, q *mdns.Msg) (*mdns.Msg, error) {
	switch scheme {
	case "https", "h2c":
		return exchangeRecordHTTP(ctx, dial, scheme, address, q)
	case "quic":
		return exchangeRecordQUIC(ctx, dial, address, q)
	}
	exchange := func(network string) (*mdns.Msg, error) {
		conn, err := dial(ctx, network, address.Host)
		if err != nil {
			return nil, err
		}
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer func() {
			if stop() {
				_ = conn.Close()
			}
		}()
		if network == "tcp" {
			stream := &mdns.Conn{Conn: conn}
			if err := stream.WriteMsg(q); err != nil {
				return nil, err
			}
			return stream.ReadMsg()
		}
		wire, err := q.Pack()
		if err != nil {
			return nil, err
		}
		if _, err := conn.Write(wire); err != nil {
			return nil, err
		}
		// A datagram can be lost, and whoever asks may have no time for more.
		again := time.AfterFunc(recordQueryRepeat, func() { _, _ = conn.Write(wire) })
		defer again.Stop()
		answer := make([]byte, buf.Size)
		n, err := conn.Read(answer)
		if err != nil {
			return nil, err
		}
		reply := new(mdns.Msg)
		return reply, reply.Unpack(answer[:n])
	}
	reply, err := exchange(scheme)
	if err == nil && scheme == "udp" && reply.Truncated {
		return exchange("tcp")
	}
	return reply, err
}

// recordQueryRepeat is how long a query over UDP waits before it is sent again.
const recordQueryRepeat = time.Second

type resolverDial func(context.Context, string, string) (net.Conn, error)

func exchangeRecordHTTP(ctx context.Context, dial resolverDial, scheme string, address *url.URL, query *mdns.Msg) (*mdns.Msg, error) {
	address.Scheme = "https"
	if address.Path == "" {
		address.Path = "/dns-query"
	}
	var transport http.RoundTripper
	if scheme == "h2c" {
		address.Scheme = "http"
		h2 := &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, network, address string, _ *tls.Config) (net.Conn, error) {
			return dial(ctx, network, address)
		}}
		defer h2.CloseIdleConnections()
		transport = h2
	} else {
		h := &http.Transport{DialContext: dial, ForceAttemptHTTP2: true}
		defer h.CloseIdleConnections()
		transport = h
	}

	wire, err := query.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address.String(), bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("DNS over HTTP request failed")
	}
	wire, err = io.ReadAll(io.LimitReader(resp.Body, buf.Size+1))
	if err != nil || len(wire) > buf.Size {
		return nil, errors.New("invalid DNS over HTTP response size")
	}
	reply := new(mdns.Msg)
	return reply, reply.Unpack(wire)
}

type resolverPacketConn struct {
	net.Conn
	peer net.Addr
}

func (c resolverPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Read(p)
	return n, c.peer, err
}

func (c resolverPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) { return c.Write(p) }

func exchangeRecordQUIC(ctx context.Context, dial resolverDial, address *url.URL, query *mdns.Msg) (*mdns.Msg, error) {
	conn, err := dial(ctx, "udp", address.Host)
	if err != nil {
		return nil, err
	}
	// The Xray link already has a fixed peer. QUIC only needs a stable address
	// for its own packet bookkeeping, even when Xray sends a resolver name.
	port, _ := strconv.Atoi(address.Port())
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	transport := &quic.Transport{Conn: resolverPacketConn{conn, peer}}
	defer func() {
		_ = conn.Close()
		_ = transport.Close()
	}()
	client, err := transport.Dial(ctx, peer, &tls.Config{
		ServerName: address.Hostname(),
		NextProtos: []string{"doq"},
		MinVersion: tls.VersionTLS13,
	}, nil)
	if err != nil {
		return nil, err
	}
	defer client.CloseWithError(0, "")
	stream, err := client.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	_ = stream.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() {
		stream.CancelRead(0)
		stream.CancelWrite(0)
	})
	defer stop()
	msg := query.Copy()
	msg.Id = 0
	framed := &mdns.Conn{Conn: &resolverStream{Conn: conn, stream: stream}}
	if err := framed.WriteMsg(msg); err != nil {
		return nil, err
	}
	if err := stream.Close(); err != nil {
		return nil, err
	}
	reply, err := framed.ReadMsg()
	if err != nil {
		return nil, err
	}
	if reply.Id != 0 {
		return nil, errors.New("invalid DNS over QUIC response ID")
	}
	reply.Id = query.Id
	return reply, nil
}

type resolverStream struct {
	net.Conn
	stream *quic.Stream
}

func (s *resolverStream) Read(p []byte) (int, error)  { return s.stream.Read(p) }
func (s *resolverStream) Write(p []byte) (int, error) { return s.stream.Write(p) }
