package owntraffic

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type DNS struct {
	Transport string `json:"transport"`
	Address   string `json:"address"`
	TLSName   string `json:"tlsName"`
	Path      string `json:"path,omitempty"`
}

func (d DNS) valid() bool {
	if _, _, ok := splitAddress(d.Address); !ok || d.TLSName != "" && !validHost(d.TLSName) {
		return false
	}
	switch d.Transport {
	case "dot":
		return d.Path == ""
	case "doh":
		return d.Path == "" || strings.HasPrefix(d.Path, "/") &&
			!strings.ContainsAny(d.Path, "?#\\") && !strings.ContainsFunc(d.Path, func(r rune) bool { return r <= 32 || r == 127 })
	default:
		return false
	}
}

func (d DNS) literalAddress() (netip.AddrPort, bool) {
	address, err := netip.ParseAddrPort(d.Address)
	return address, err == nil && d.valid() && d.TLSName != ""
}

func (d DNS) eligible(allowLocal bool) bool {
	address, ok := d.literalAddress()
	return ok && allowedAddress(address.Addr(), allowLocal)
}

// Resolver sends DNS through dial to the checked transport address, keeping the TLS identity.
func (d DNS) Resolver(dial Dial, allowLocal bool) (Lookup, error) {
	return d.resolver(dial, allowLocal, &tls.Config{})
}

// VerifyPath proves that a lazy carrier can reach the policy's resolver.
func (d DNS) VerifyPath(ctx context.Context, dial Dial) error {
	return d.verifyPath(ctx, dial, &tls.Config{})
}

func (d DNS) verifyPath(ctx context.Context, dial Dial, config *tls.Config) error {
	if !d.eligible(false) || dial == nil {
		return NoEligibleRoute
	}
	address, _ := d.literalAddress()
	target := netip.AddrPortFrom(address.Addr().Unmap(), address.Port()).String()
	raw, err := dial(ctx, "tcp", target)
	if err != nil {
		return tlsReason(err)
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	config = config.Clone()
	config.ServerName = strings.TrimSuffix(d.TLSName, ".")
	secured := tls.Client(raw, config)
	if err := secured.HandshakeContext(ctx); err != nil {
		return tlsReason(err)
	}
	return nil
}

func (d DNS) resolver(dial Dial, allowLocal bool, config *tls.Config) (Lookup, error) {
	address, ok := d.literalAddress()
	if !ok || dial == nil {
		return nil, NoEligibleRoute
	}
	if !allowedAddress(address.Addr(), allowLocal) {
		return nil, AddressRejected
	}
	target := netip.AddrPortFrom(address.Addr().Unmap(), address.Port()).String()
	config = config.Clone()
	config.ServerName = strings.TrimSuffix(d.TLSName, ".")
	return func(ctx context.Context, name string, family Family) (Answers, error) {
		qtype := uint16(dns.TypeA)
		if family == IPv6 {
			qtype = dns.TypeAAAA
		} else if family != IPv4 {
			return Answers{}, InvalidPolicy
		}
		query := new(dns.Msg).SetQuestion(dns.Fqdn(name), qtype)
		var answer *dns.Msg
		var err error
		if d.Transport == "doh" {
			answer, err = d.https(ctx, dial, config, target, query)
		} else {
			answer, err = dot(ctx, dial, config, target, query)
		}
		if err != nil {
			return Answers{}, tlsReason(err)
		}
		return checkedDNSAnswer(query, answer)
	}, nil
}

func tlsReason(err error) Failure {
	var verification *tls.CertificateVerificationError
	if errors.As(err, &verification) {
		return Identity
	}
	return Reason(err)
}

func dot(ctx context.Context, dial Dial, config *tls.Config, target string, query *dns.Msg) (*dns.Msg, error) {
	raw, err := dial(ctx, "tcp", target)
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	secured := tls.Client(raw, config)
	if err := secured.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	answer, _, err := (&dns.Client{Net: "tcp-tls"}).ExchangeWithConnContext(ctx, query, &dns.Conn{Conn: secured})
	return answer, err
}

func (d DNS) https(ctx context.Context, dial Dial, config *tls.Config, target string, query *dns.Msg) (*dns.Msg, error) {
	path := d.Path
	if path == "" {
		path = "/dns-query"
	}
	port := netip.MustParseAddrPort(target).Port()
	u := &url.URL{Scheme: "https", Host: net.JoinHostPort(config.ServerName, strconv.Itoa(int(port)))}
	if port == 443 {
		u.Host = config.ServerName
		if strings.Contains(u.Host, ":") {
			u.Host = "[" + u.Host + "]"
		}
	}
	var err error
	u.Path, err = url.PathUnescape(path)
	if err != nil {
		return nil, InvalidPolicy
	}
	u.RawPath = path
	wire, err := query.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	transport := &http.Transport{
		DialContext: func(_ context.Context, network, _ string) (net.Conn, error) {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return dial(ctx, network, target)
		},
		TLSClientConfig:        config,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 16 << 10,
	}
	client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	media, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK || media != "application/dns-message" {
		return nil, Destination
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, dns.MaxMsgSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > dns.MaxMsgSize {
		return nil, Destination
	}
	answer := new(dns.Msg)
	return answer, answer.Unpack(body)
}

func checkedDNSAnswer(query, answer *dns.Msg) (Answers, error) {
	if !answer.Response || answer.Truncated || answer.Opcode != dns.OpcodeQuery || query.Id != answer.Id ||
		len(answer.Question) != 1 || answer.Rcode != dns.RcodeSuccess {
		return Answers{}, Destination
	}
	q, a := query.Question[0], answer.Question[0]
	if !strings.EqualFold(q.Name, a.Name) || q.Qclass != a.Qclass || q.Qtype != a.Qtype {
		return Answers{}, AddressRejected
	}

	var result Answers
	addTTL := func(ttl uint32) {
		delay := time.Duration(ttl) * time.Second
		if !result.TTLKnown || delay < result.TTL {
			result.TTL, result.TTLKnown = delay, true
		}
	}
	name := normalizeName(q.Name)
	seen := make(map[string]bool)
	for range 16 {
		if name == "" || seen[name] {
			return Answers{}, AddressRejected
		}
		seen[name] = true
		var next string
		for _, rr := range answer.Answer {
			if rr.Header().Class != dns.ClassINET || normalizeName(rr.Header().Name) != name {
				continue
			}
			var ip net.IP
			switch r := rr.(type) {
			case *dns.CNAME:
				target := normalizeName(r.Target)
				if target == "" || next != "" && target != next {
					return Answers{}, AddressRejected
				}
				next = target
				addTTL(r.Hdr.Ttl)
			case *dns.A:
				if q.Qtype == dns.TypeA {
					ip = r.A
				}
			case *dns.AAAA:
				if q.Qtype == dns.TypeAAAA {
					ip = r.AAAA
				}
			}
			if ip != nil {
				addr, ok := netip.AddrFromSlice(ip)
				if !ok {
					return Answers{}, AddressRejected
				}
				result.Addresses = append(result.Addresses, addr.Unmap())
				addTTL(rr.Header().Ttl)
			}
		}
		if next == "" {
			if len(result.Addresses) == 0 {
				return Answers{}, Destination
			}
			return result, nil
		}
		if len(result.Addresses) != 0 {
			return Answers{}, AddressRejected
		}
		name = next
	}
	return Answers{}, AddressRejected
}
