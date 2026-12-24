//go:build !no_mihomo

package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/metacubex/mihomo/dns"
	D "github.com/miekg/dns"
)

const (
	deviceLookupDelay = time.Second
	deviceAnswerTTL   = 60
)

type deviceDNSClient struct {
	run *mihomoRun // nil for a lookup outside a session
}

func init() {
	dns.RegisterEasyTierDnsClient(mihomoconfig.DeviceResolverName, deviceDNSClient{})
}

func (deviceDNSClient) Address() string  { return mihomoconfig.DeviceResolverName }
func (deviceDNSClient) ResetConnection() {}

var deviceResolverSequence atomic.Uint64

// deviceResolverName is the name under which mihomo finds the run's own client.
// Mihomo passes a client no config, and a lookup it retries after a stop would
// pass for one outside a session. The caller holds mihomoParseMu.
func (r *mihomoRun) deviceResolverName() string {
	if r.deviceResolver == "" {
		r.deviceResolver = fmt.Sprintf("%s-%d", mihomoconfig.DeviceResolverName, deviceResolverSequence.Add(1))
		context.AfterFunc(r.life, dns.RegisterEasyTierDnsClient(r.deviceResolver, deviceDNSClient{run: r}))
	}
	return r.deviceResolver
}

func (c deviceDNSClient) ExchangeContext(ctx context.Context, q *D.Msg) (*D.Msg, error) {
	if len(q.Question) != 1 || q.Question[0].Qtype != D.TypeA {
		// Returned at once, this is the one error mihomo logs when every
		// resolver fails an AAAA or HTTPS lookup.
		return nil, errors.New("device DNS is not asked for this record type, the lookup failed at the other resolvers")
	}
	if c.run != nil {
		work := c.run.admitDNS(nil)
		if work == nil {
			return nil, errSessionEnded
		}
		defer work.jobs.Done()
		lookup, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(work.life, cancel)
		defer stop()
		ctx = lookup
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
	name := q.Question[0].Name
	go func() {
		ips, err := lookupDevice(ctx, strings.TrimSuffix(name, "."), D.TypeA)
		done <- result{ips, err}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case answer := <-done:
		if answer.err != nil {
			return nil, answer.err
		}
		reply := new(D.Msg).SetReply(q)
		header := D.RR_Header{Name: name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: deviceAnswerTTL}
		for _, ip := range answer.ips {
			ip = ip.To4()
			addr, ok := netip.AddrFromSlice(ip)
			// Networks that block a name answer with such an address.
			if !ok || addr.IsUnspecified() || addr.IsLoopback() {
				continue
			}
			if _, fake := fakeAddressName(addr); fake {
				continue
			}
			reply.Answer = append(reply.Answer, &D.A{Hdr: header, A: ip})
		}
		if len(reply.Answer) == 0 {
			return nil, errors.New("device DNS returned no usable IPv4 address")
		}
		return reply, nil
	}
}
