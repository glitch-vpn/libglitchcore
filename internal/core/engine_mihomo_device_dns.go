//go:build !no_mihomo

package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/metacubex/mihomo/dns"
	D "github.com/miekg/dns"
)

const (
	deviceLookupDelay = time.Second
	deviceAnswerTTL   = 60
)

type deviceDNSClient struct{}

func init() {
	dns.RegisterEasyTierDnsClient(mihomoconfig.DeviceResolverName, deviceDNSClient{})
}

func (deviceDNSClient) Address() string  { return mihomoconfig.DeviceResolverName }
func (deviceDNSClient) ResetConnection() {}

func (deviceDNSClient) ExchangeContext(ctx context.Context, q *D.Msg) (*D.Msg, error) {
	if len(q.Question) != 1 || q.Question[0].Qtype != D.TypeA {
		return nil, errors.New("device DNS needs one A question")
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
		ips, err := lookupIPv4(ctx, strings.TrimSuffix(name, "."))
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
			if !ok {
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
