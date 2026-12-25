package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/miekg/dns"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
)

// secondLookupLimit bounds what the resolvers asked after the device's get.
const secondLookupLimit = 3 * time.Second

// errNameDenied is an encrypted resolver's word that there is no such name, which
// no network can make up.
var errNameDenied = errors.New("the name does not exist")

// lookupPause keeps a name from being asked for at every dial and reset.
type lookupPause struct {
	until  time.Time
	misses int
}

// failed waits a second, then twice as long each time: up to a minute, since a
// sign-in page or a router with no line answers for names too, or a quarter of an
// hour where the name was denied for sure.
func (p *lookupPause) failed(err error) {
	longest := time.Minute
	if errors.Is(err, errNameDenied) {
		longest = 15 * time.Minute
	}
	p.until = time.Now().Add(min(longest, time.Second<<min(p.misses, 10)))
	p.misses++
}

// askSecondResolver asks for a name the device's own resolvers give no address or
// a false one for: the session's resolvers in turn and nobody after them, or the
// public pair over HTTPS where it names none. Each is asked for IPv4, then IPv6.
// A denial by one of the pair ends the search; a chosen filter can deny a name
// that the next one knows.
func askSecondResolver(ctx context.Context, host string, session dnsconfig.Config) (net.IP, error) {
	servers := session.NormalizedServers("")
	chosen := len(servers) != 0
	if !chosen {
		servers = []string{"https://" + dnsconfig.DefaultResolver + "/dns-query", "https://8.8.8.8/dns-query"}
	}
	var err error
	for _, server := range servers {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var ip net.IP
		asking, cancel := context.WithTimeout(ctx, secondLookupLimit/time.Duration(len(servers)))
		ip, err = askOneResolver(asking, server, dns.Fqdn(host))
		cancel()
		if ip != nil || !chosen && errors.Is(err, errNameDenied) {
			return ip, err
		}
	}
	return nil, err
}

func askOneResolver(ctx context.Context, server, name string) (net.IP, error) {
	for _, record := range []uint16{dns.TypeA, dns.TypeAAAA} {
		answer, err := askOutside(ctx, server, new(dns.Msg).SetQuestion(name, record))
		if err != nil {
			return nil, err
		}
		if answer.Rcode == dns.RcodeNameError && dnsconfig.Scheme(server) == "https" {
			return nil, errNameDenied
		}
		for _, ip := range dnsconfig.AnswerIPs(name, answer.Answer) {
			if !leadsNowhere(ip) {
				return ip, nil
			}
		}
	}
	return nil, errors.New("the resolver has no address for the name")
}

func leadsNowhere(ip net.IP) bool {
	addr, _ := netip.AddrFromSlice(ip)
	_, fake := fakeAddressName(addr)
	return fake || ip.IsUnspecified() || ip.IsLoopback()
}

// askOutside asks one server, plain or over HTTPS, past any tunnel; tests replace it.
var askOutside = func(ctx context.Context, server string, query *dns.Msg) (*dns.Msg, error) {
	if dnsconfig.Scheme(server) != "" {
		return askOverHTTPS(ctx, outsideHTTPS, server, query)
	}
	if addr, err := netip.ParseAddr(server); err == nil {
		server = netip.AddrPortFrom(addr, 53).String()
	} else if _, err := netip.ParseAddrPort(server); err != nil {
		return nil, errResolverUnfit
	}
	dialer, err := outsideDialer()
	if err != nil {
		return nil, err
	}
	return exchangeDNS(ctx, &dns.Client{Net: "udp", Dialer: dialer}, server, query)
}

// errResolverUnfit: a resolver's name would be looked up by the system, in the tunnel.
var errResolverUnfit = errors.New("not a plain or DNS over HTTPS server given by its address")

// outsideHTTPS has one connection to a resolver for all the names of a pool. It
// goes soon after, so that none of another network is left.
var outsideHTTPS = &http.Transport{
	DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		dialer, err := outsideDialer()
		if err != nil {
			return nil, err
		}
		return dialer.DialContext(ctx, network, address)
	},
	ForceAttemptHTTP2:   true,
	MaxConnsPerHost:     1,
	TLSHandshakeTimeout: secondLookupLimit,
	IdleConnTimeout:     secondLookupLimit,
}

func askOverHTTPS(ctx context.Context, transport *http.Transport, server string, query *dns.Msg) (*dns.Msg, error) {
	query.Id = 0
	question, err := query.Pack()
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, server, bytes.NewReader(question))
	if err != nil {
		return nil, err
	}
	if _, err := netip.ParseAddr(request.URL.Hostname()); err != nil || request.URL.Scheme != "https" {
		return nil, errResolverUnfit
	}
	request.Header.Set("Content-Type", "application/dns-message")
	request.Header.Set("User-Agent", "")
	response, err := transport.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	packed, err := io.ReadAll(io.LimitReader(response.Body, dns.MaxMsgSize))
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DNS over HTTPS answered with status %d", response.StatusCode)
	}
	answer := new(dns.Msg)
	return answer, answer.Unpack(packed)
}

// lookupServer is the device's answer for a server's name; tests replace it.
var lookupServer = func(ctx context.Context, host string, record uint16) ([]net.IP, error) {
	if systemResolverIsTunneled() {
		return lookupPhysical(ctx, host, record)
	}
	family := "ip4"
	if record == dns.TypeAAAA {
		family = "ip6"
	}
	return net.DefaultResolver.LookupIP(ctx, family, host)
}

// exchangeDNS closes its socket when ctx is canceled: the client's own exchange
// minds the deadline alone.
func exchangeDNS(ctx context.Context, client *dns.Client, server string, query *dns.Msg) (*dns.Msg, error) {
	conn, err := client.DialContext(ctx, server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	answer, _, err := client.ExchangeWithConnContext(ctx, query, conn)
	return answer, err
}
