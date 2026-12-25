package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/miekg/dns"
)

var (
	// errResolverSilent: no DNS server answered at all, not even with a refusal.
	errResolverSilent = errors.New("no DNS server answered")

	// errNameRefused: DNS servers answered, and none with an address.
	errNameRefused = errors.New("the name has no address")

	// errServerFailure is the refusal of a server that could not find out, so the
	// next one is asked.
	errServerFailure = fmt.Errorf("%w: the DNS server failed or refused", errNameRefused)

	// errNameDenied is the refusal of an encrypted resolver, which no network can
	// make up.
	errNameDenied = fmt.Errorf("%w, says an encrypted resolver", errNameRefused)

	// errNoSuchRecord: the name is there, with no address of the family asked for.
	errNoSuchRecord = fmt.Errorf("%w of this family", errNameRefused)

	errNoSecondResolver = errors.New("no other DNS server may be asked")
)

// nameServer is one DNS server as a lookup reaches it.
type nameServer struct {
	network, address string
	url              string // of a DNS over HTTPS server, "" for any other
	tlsName          string // of a DNS over TLS server, "" for any other
}

func plainNameServer(network string, server netip.AddrPort) nameServer {
	family := "4"
	if server.Addr().Is6() {
		family = "6"
	}
	return nameServer{network: network + family, address: server.String()}
}

// The public resolvers a server's name is asked of where the session names none.
var (
	publicPlainResolvers = []nameServer{
		{network: "udp4", address: dnsconfig.DefaultResolver + ":53"},
		{network: "udp4", address: dnsconfig.SecondResolver + ":53"},
	}
	publicEncryptedResolvers = []nameServer{
		{network: "tcp4", address: dnsconfig.DefaultResolver + ":443", url: "https://" + dnsconfig.DefaultResolver + "/dns-query"},
		{network: "tcp4", address: dnsconfig.SecondResolver + ":443", url: "https://" + dnsconfig.SecondResolver + "/dns-query"},
	}
)

// nextResolverWait is how long one resolver is waited for before the next is
// asked beside it.
const nextResolverWait = 500 * time.Millisecond

// askSecondResolver asks past the device's resolvers: the ones the session names
// and nobody after them, or the public pair over HTTPS when it names none.
func (n *serverNames) askSecondResolver(ctx context.Context, host string, session dnsconfig.Config) (nameAnswer, error) {
	ctx, cancel := context.WithTimeout(ctx, secondLookupLimit)
	defer cancel()
	servers, all := publicEncryptedResolvers, false
	if len(session.NormalizedServers("")) != 0 {
		all = true
		var err error
		if servers, err = n.sessionNameServers(ctx, session); len(servers) == 0 {
			return nameAnswer{}, err
		}
	}
	return askForEitherFamily(ctx, all, servers, host)
}

func askForEitherFamily(ctx context.Context, all bool, servers []nameServer, host string) (nameAnswer, error) {
	answer, err := askInTurn(ctx, nextResolverWait, all, servers, host, dns.TypeA)
	if errors.Is(err, errNoSuchRecord) || errors.Is(err, errServerFailure) {
		answer, err = askInTurn(ctx, nextResolverWait, all, servers, host, dns.TypeAAAA)
	}
	return answer, err
}

// askInTurn asks each server when the one before it failed, or has been silent
// for wait. The first to give an address decides, or, unless all are to be asked,
// to say there is none.
func askInTurn(ctx context.Context, wait time.Duration, all bool, servers []nameServer, host string, record uint16) (nameAnswer, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type reply struct {
		answer nameAnswer
		err    error
	}
	replies := make(chan reply, len(servers))
	last := errResolverSilent
	due := time.After(0)
	for next, running := 0, 0; next < len(servers) || running > 0; {
		if next == len(servers) {
			due = nil
		}
		if ctx.Err() != nil {
			return nameAnswer{}, last
		}
		select {
		case <-ctx.Done():
			return nameAnswer{}, last
		case <-due:
			server := servers[next]
			next, running = next+1, running+1
			go func() {
				answer, err := askNameServer(ctx, server, host, record)
				replies <- reply{answer, err}
			}()
			due = time.After(wait)
		case got := <-replies:
			running--
			denied := errors.Is(got.err, errNameRefused) && !errors.Is(got.err, errServerFailure)
			if got.err == nil || denied && !all {
				return got.answer, got.err
			}
			if denied || !errors.Is(last, errNameRefused) {
				last = got.err
			}
			due = time.After(0)
		}
	}
	return nameAnswer{}, last
}

// askNameServer repeats a plain question that may have been lost. An encrypted
// one is TCP's to carry.
func askNameServer(ctx context.Context, server nameServer, host string, record uint16) (nameAnswer, error) {
	if server.url == "" && server.tlsName == "" {
		ips, err := queryNameServers(ctx, host, record, []nameServer{server})
		if err != nil {
			return nameAnswer{}, err
		}
		usable, nowhere := serverAddresses(ips)
		if len(usable) == 0 {
			return nameAnswer{ips: nowhere}, errNameRefused
		}
		return nameAnswer{ips: usable, life: serverNameLife}, nil
	}
	query, err := addressQuestion(host, record)
	if err != nil {
		return nameAnswer{}, err
	}
	answer, err := exchangeOutside(ctx, server, query)
	if err != nil {
		return nameAnswer{}, fmt.Errorf("%w: %w", errResolverSilent, err)
	}
	ips, err := addressesIn(query, answer)
	if err == nil {
		if ips, _ = serverAddresses(ips); len(ips) == 0 {
			err = errNameRefused
		}
	}
	if errors.Is(err, errNameRefused) && !errors.Is(err, errServerFailure) {
		err = joinedError{errNameDenied, err}
	}
	return nameAnswer{ips: ips, life: lifeOf(answer), proven: err == nil}, err
}

func addressQuestion(host string, record uint16) (*dns.Msg, error) {
	name := dns.Fqdn(host)
	if _, ok := dns.IsDomainName(name); !ok {
		return nil, errors.New("invalid server DNS name")
	}
	return new(dns.Msg).SetQuestion(name, record), nil
}

// addressesIn leaves out what a tunnel made up for the name.
func addressesIn(query, answer *dns.Msg) ([]net.IP, error) {
	question := query.Question[0]
	refusal := errNameRefused
	switch {
	case answer.Response && answer.Rcode == dns.RcodeSuccess:
		usable, nowhere := serverAddresses(dnsconfig.AnswerIPs(question.Name, answer.Answer))
		if ips := append(usable, nowhere...); len(ips) != 0 {
			return ips, nil
		}
		refusal = errNoSuchRecord
	case answer.Rcode != dns.RcodeNameError:
		refusal = errServerFailure
	}
	return nil, fmt.Errorf("%w: no %s record (rcode %d)", refusal, dns.TypeToString[question.Qtype], answer.Rcode)
}

func lifeOf(answer *dns.Msg) time.Duration {
	life := uint32(serverNameLife / time.Second)
	for i, record := range answer.Answer {
		if ttl := record.Header().Ttl; i == 0 || ttl < life {
			life = ttl
		}
	}
	return max(time.Second, time.Duration(life)*time.Second)
}

// nameServerFirstWait is how long a server has for the first question. Each
// further round waits twice as long, so one that always answers late is heard too.
const nameServerFirstWait = 500 * time.Millisecond

// queryNameServers asks the servers for the name's A or AAAA records in turn, and
// those that stayed silent again until ctx ends, as Windows' own client does: a
// resolver, or a Wi-Fi link, can lose a single question. The first address wins.
// Silence from all of them is errResolverSilent.
func queryNameServers(ctx context.Context, host string, record uint16, unanswered []nameServer) ([]net.IP, error) {
	query, err := addressQuestion(host, record)
	if err != nil {
		return nil, err
	}
	if len(unanswered) == 0 {
		return nil, errNoSystemNameServers
	}
	if _, bounded := ctx.Deadline(); !bounded {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, deviceLookupLimit)
		defer cancel()
	}
	var refusal, lastErr error
	for wait := nameServerFirstWait; ; wait *= 2 {
		round := time.After(wait)
		var silent []nameServer
		for _, server := range unanswered {
			answer, err := askForAnswer(ctx, wait, server, query)
			if err != nil {
				lastErr = err
				silent = append(silent, server)
				continue
			}
			ips, err := addressesIn(query, answer)
			if err == nil {
				return ips, nil
			}
			if refusal == nil || errors.Is(refusal, errServerFailure) {
				refusal = err
			}
		}
		unanswered = silent
		if len(unanswered) == 0 {
			return nil, refusal
		}
		// A question that failed at once does not bring the next round forward.
		select {
		case <-round:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			if refusal != nil {
				return nil, refusal
			}
			return nil, fmt.Errorf("%w: %w", errResolverSilent, lastErr)
		}
	}
}

var errNoSystemNameServers = fmt.Errorf("%w: the physical interface has no DNS servers", errResolverSilent)

func askForAnswer(ctx context.Context, wait time.Duration, server nameServer, query *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	answer, err := exchangeOutside(ctx, server, query)
	if family, udp := strings.CutPrefix(server.network, "udp"); udp && err == nil && answer.Truncated {
		server.network = "tcp" + family
		answer, err = exchangeOutside(ctx, server, query)
	}
	if err == nil && answer.Truncated {
		return nil, errors.New("the DNS answer is truncated")
	}
	return answer, err
}

// exchangeOutside asks one server past any tunnel; tests replace it.
var exchangeOutside = func(ctx context.Context, server nameServer, query *dns.Msg) (*dns.Msg, error) {
	if server.url != "" {
		return encryptedDNS.exchange(ctx, server, query)
	}
	conn, err := dialNameServer(ctx, server)
	if err != nil {
		return nil, err
	}
	return exchangeDNS(ctx, conn, query)
}

type nameServerDial func(ctx context.Context, network, address string) (net.Conn, error)

type nameServerDialKey struct{}

// askingThrough has the lookups under the context reach their DNS servers by dial,
// in place of the interface xray's servers are reached by.
func askingThrough(ctx context.Context, dial nameServerDial) context.Context {
	return context.WithValue(ctx, nameServerDialKey{}, dial)
}

func dialNameServer(ctx context.Context, server nameServer) (net.Conn, error) {
	dial, ok := ctx.Value(nameServerDialKey{}).(nameServerDial)
	if !ok {
		dialer, err := outsideDialer()
		if err != nil {
			return nil, err
		}
		dial = dialer.DialContext
	}
	conn, err := dial(ctx, server.network, server.address)
	if err != nil || server.tlsName == "" {
		return conn, err
	}
	return tls.Client(conn, &tls.Config{ServerName: server.tlsName}), nil
}

// exchangeDNS closes conn, when ctx is canceled too: the client's own exchange
// minds the deadline alone.
func exchangeDNS(ctx context.Context, conn net.Conn, query *dns.Msg) (*dns.Msg, error) {
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	var client dns.Client
	answer, _, err := client.ExchangeWithConnContext(ctx, query, &dns.Conn{Conn: conn, UDPSize: 1232})
	return answer, err
}

// dnsOverHTTPS asks resolvers of RFC 8484, each at its server's address whatever
// its URL names. The names of a pool share one connection to each.
type dnsOverHTTPS struct {
	mu         sync.Mutex
	transports map[nameServer]*http.Transport
	connected  map[nameServer]bool // a server took a connection, and has not failed since
	trust      *tls.Config         // nil for the system's certificates
}

var encryptedDNS dnsOverHTTPS

const (
	dnsMessageType = "application/dns-message"

	// encryptedConnectLimit ends a dial that outlives the question it was for.
	encryptedConnectLimit = 5 * time.Second
)

func (d *dnsOverHTTPS) exchange(ctx context.Context, server nameServer, query *dns.Msg) (*dns.Msg, error) {
	asked := query.Copy()
	asked.Id = 0 // as RFC 8484 has it, so that caches answer alike
	question, err := asked.Pack()
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, server.url, bytes.NewReader(question))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", dnsMessageType)
	request.Header.Set("Accept", dnsMessageType)
	request.Header.Set("User-Agent", "")
	transport := d.transport(server)
	response, err := transport.RoundTrip(request)
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			d.drop(server, transport) // or the next question would wait on a dead connection
		}
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DNS over HTTPS answered with status %d", response.StatusCode)
	}
	if kind, _, err := mime.ParseMediaType(response.Header.Get("Content-Type")); err != nil || kind != dnsMessageType {
		return nil, errors.New("DNS over HTTPS answered with something else than a DNS message")
	}
	packed, err := io.ReadAll(io.LimitReader(response.Body, dns.MaxMsgSize+1))
	if err != nil {
		return nil, err
	}
	if len(packed) > dns.MaxMsgSize {
		return nil, errors.New("DNS over HTTPS answered with too long a message")
	}
	answer := new(dns.Msg)
	if err := answer.Unpack(packed); err != nil {
		return nil, err
	}
	if !answer.Response || len(answer.Question) != 1 ||
		answer.Question[0].Qtype != query.Question[0].Qtype || answer.Question[0].Qclass != query.Question[0].Qclass ||
		!strings.EqualFold(answer.Question[0].Name, query.Question[0].Name) {
		return nil, errors.New("DNS over HTTPS answered another question")
	}
	answer.Id = query.Id
	return answer, nil
}

func (d *dnsOverHTTPS) transport(server nameServer) *http.Transport {
	d.mu.Lock()
	defer d.mu.Unlock()
	if transport := d.transports[server]; transport != nil {
		return transport
	}
	transport := &http.Transport{
		TLSClientConfig:     d.trust.Clone(),
		ForceAttemptHTTP2:   true,
		MaxConnsPerHost:     1,
		IdleConnTimeout:     10 * time.Second,
		TLSHandshakeTimeout: encryptedConnectLimit,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, encryptedConnectLimit)
			defer cancel()
			conn, err := dialNameServer(ctx, nameServer{network: network, address: server.address})
			if err == nil {
				d.mu.Lock()
				if d.connected == nil {
					d.connected = map[nameServer]bool{}
				}
				d.connected[server] = true
				d.mu.Unlock()
			}
			return conn, err
		},
	}
	if d.transports == nil {
		d.transports = map[nameServer]*http.Transport{}
	}
	d.transports[server] = transport
	return transport
}

// reached says that one of the servers took a connection. Its answer may be on
// the way over a slow link.
func (d *dnsOverHTTPS) reached(servers []nameServer) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.ContainsFunc(servers, func(server nameServer) bool { return d.connected[server] })
}

func (d *dnsOverHTTPS) drop(server nameServer, transport *http.Transport) {
	d.mu.Lock()
	if d.transports[server] == transport {
		delete(d.transports, server)
		delete(d.connected, server)
	}
	d.mu.Unlock()
	transport.CloseIdleConnections()
}

func (d *dnsOverHTTPS) closeAll() {
	d.mu.Lock()
	transports := d.transports
	d.transports, d.connected = nil, nil
	d.mu.Unlock()
	for _, transport := range transports {
		transport.CloseIdleConnections()
	}
}

// sessionNameServers are the DNS servers a session names, as far as a lookup of
// the core's own can ask them: plain, TCP, TLS and HTTPS ones. One of the last two
// given by a name is found first, and its certificate shows whether rightly.
// Without a server the error says why.
func (n *serverNames) sessionNameServers(ctx context.Context, session dnsconfig.Config) ([]nameServer, error) {
	hosts := session.NormalizedHosts()
	none := errNoSecondResolver
	var servers []nameServer
	for _, named := range session.NormalizedServers("") {
		scheme := dnsconfig.Scheme(named)
		if scheme == "" {
			if address, ok := nameServerAddress(named); ok {
				servers = append(servers, plainNameServer("udp", address))
			}
			continue
		}
		link, err := url.Parse(named)
		if err != nil {
			continue
		}
		link.Scheme = strings.TrimSuffix(scheme, "+local")
		link.Fragment = ""
		port := map[string]uint64{"tcp": 53, "tls": 853, "https": 443}[link.Scheme]
		if port == 0 {
			continue
		}
		if link.Port() != "" {
			if port, err = strconv.ParseUint(link.Port(), 10, 16); err != nil {
				continue
			}
		}
		host := link.Hostname()
		addr, err := netip.ParseAddr(host)
		if pinned := hosts[host]; err != nil && len(pinned) != 0 {
			addr, err = netip.ParseAddr(pinned[0])
		}
		if err != nil && link.Scheme != "tcp" {
			if addr, err = n.findNameServer(ctx, host); err != nil {
				none = err
			}
		}
		if err != nil {
			continue
		}
		server := plainNameServer("tcp", netip.AddrPortFrom(addr.Unmap(), uint16(port)))
		switch link.Scheme {
		case "https":
			server.url = link.String()
		case "tls":
			server.tlsName = host
		}
		servers = append(servers, server)
	}
	return servers, none
}

// findNameServer looks a resolver's own name up: of the device's resolvers, and
// of the public pair where they give no address. Neither hears the server's name.
func (n *serverNames) findNameServer(ctx context.Context, host string) (netip.Addr, error) {
	answer, err := n.answer(ctx, "resolver "+canonicalHost(host), func(ctx context.Context) (nameAnswer, error) {
		if ips, err := askDeviceForServer(ctx, host, true, nextResolverWait); err == nil {
			return nameAnswer{ips: ips, life: serverNameLife}, nil
		}
		ctx, cancel := context.WithTimeout(ctx, secondLookupLimit)
		defer cancel()
		return askForEitherFamily(ctx, false, publicEncryptedResolvers, host)
	})
	if err != nil {
		return netip.Addr{}, err
	}
	addr, _ := netip.AddrFromSlice(answer.ips[0])
	return addr.Unmap(), nil
}

func nameServerAddress(server string) (netip.AddrPort, bool) {
	if address, err := netip.ParseAddrPort(server); err == nil {
		return netip.AddrPortFrom(address.Addr().Unmap(), address.Port()), true
	}
	addr, err := netip.ParseAddr(server)
	return netip.AddrPortFrom(addr.Unmap(), 53), err == nil
}
