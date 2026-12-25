//go:build !no_mihomo

package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	mihomoConfig "github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/dns"
	D "github.com/miekg/dns"
)

const deviceLookupDelay = time.Second

// deviceDNSClient is the device's resolver for a lookup outside a session,
// beside the public ones mihomo asks at the same time.
type deviceDNSClient struct{}

func init() {
	dns.RegisterEasyTierDnsClient(mihomoconfig.DeviceResolverName, deviceDNSClient{})
}

func (deviceDNSClient) Address() string  { return mihomoconfig.DeviceResolverName }
func (deviceDNSClient) ResetConnection() {}

func (deviceDNSClient) ExchangeContext(ctx context.Context, q *D.Msg) (*D.Msg, error) {
	if len(q.Question) != 1 || q.Question[0].Qtype != D.TypeA {
		// Returned at once, this is the one error mihomo logs when every
		// resolver fails an AAAA or HTTPS lookup.
		return nil, errors.New("device DNS is not asked for this record type, the lookup failed at the other resolvers")
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(deviceLookupDelay):
	}

	// Mihomo waits for every client. A Windows DNS read can outlive cancellation.
	type result struct {
		ips []net.IP
		err error
	}
	done := make(chan result, 1)
	go func() {
		ips, err := lookupDevice(ctx, strings.TrimSuffix(q.Question[0].Name, "."), D.TypeA)
		done <- result{ips, err}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case answer := <-done:
		if answer.err != nil {
			return nil, answer.err
		}
		usable, _ := serverAddresses(answer.ips)
		if len(usable) == 0 {
			return nil, errors.New("device DNS returned no usable IPv4 address")
		}
		return addressReply(q, nameAnswer{ips: usable, life: serverNameLife}), nil
	}
}

func addressReply(q *D.Msg, answer nameAnswer) *D.Msg {
	reply := new(D.Msg).SetReply(q)
	question := q.Question[0]
	header := D.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: D.ClassINET, Ttl: uint32(answer.life / time.Second)}
	for _, ip := range answer.ips {
		if question.Qtype == D.TypeAAAA {
			reply.Answer = append(reply.Answer, &D.AAAA{Hdr: header, AAAA: ip})
		} else if ip = ip.To4(); ip != nil {
			reply.Answer = append(reply.Answer, &D.A{Hdr: header, A: ip})
		}
	}
	return reply
}

var serverResolverSequence atomic.Uint64

// bindServerResolver gives the config the run's own client for its servers'
// names. Mihomo passes a client no config, and a lookup it retries after a stop
// would pass for the next session's. The caller holds mihomoParseMu.
func (r *mihomoRun) bindServerResolver(config *mihomoConfig.Config) {
	if config.DNS == nil {
		return
	}
	for i := range config.DNS.ProxyServerNameserver {
		server := &config.DNS.ProxyServerNameserver[i]
		if server.Net != "easytier" || server.Addr != mihomoconfig.ServerResolverName {
			continue
		}
		if r.serverResolver == "" {
			r.serverResolver = fmt.Sprintf("%s-%d", mihomoconfig.ServerResolverName, serverResolverSequence.Add(1))
			context.AfterFunc(r.life, dns.RegisterEasyTierDnsClient(r.serverResolver, serverDNSClient{r}))
		}
		server.Addr = r.serverResolver
	}
}

// serverDNSClient answers mihomo's lookups of a session's servers.
type serverDNSClient struct{ run *mihomoRun }

func (serverDNSClient) Address() string  { return mihomoconfig.ServerResolverName }
func (serverDNSClient) ResetConnection() {}

func (c serverDNSClient) ExchangeContext(ctx context.Context, q *D.Msg) (*D.Msg, error) {
	if len(q.Question) != 1 {
		return nil, errors.New("not one DNS question")
	}
	work := c.run.admitDNS(nil)
	if work == nil {
		return nil, errSessionEnded
	}
	defer work.jobs.Done()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(work.life, cancel)()

	names := &c.run.session.names
	host := strings.TrimSuffix(q.Question[0].Name, ".")
	record := q.Question[0].Qtype
	if record != D.TypeA && record != D.TypeAAAA {
		proves, _ := names.proves(host)
		return relayPublicly(ctx, q, proves)
	}
	answer, err := names.mihomoServer(ctx, host, record)
	if errors.Is(err, errNameRefused) {
		// Mihomo asks again at once after an error.
		return new(D.Msg).SetReply(q), nil
	}
	if err != nil {
		return nil, err
	}
	return addressReply(q, answer), nil
}

// relayPublicly passes on a question about a server that is not for its address,
// such as the one for its ECH keys.
func relayPublicly(ctx context.Context, q *D.Msg, proves bool) (reply *D.Msg, err error) {
	servers := publicPlainResolvers
	if proves {
		servers = slices.Concat(publicEncryptedResolvers, publicPlainResolvers)
	}
	ctx = askingThrough(ctx, dialLikeMihomo)
	err = errResolverSilent
	for _, server := range servers {
		if reply, err = askForAnswer(ctx, time.Second, server, q); err == nil && reply.Rcode != D.RcodeServerFailure && reply.Rcode != D.RcodeRefused {
			return reply, nil
		}
	}
	return reply, err
}
