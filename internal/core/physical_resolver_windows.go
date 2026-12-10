package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/metacubex/sing/common/control"
	"github.com/miekg/dns"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func trafficBlockUsesPhysicalDNS() bool {
	trafficBlockMu.Lock()
	defer trafficBlockMu.Unlock()
	if trafficBlock.known || trafficBlockStored == nil {
		return heldOn()
	}
	rec, err := trafficBlockStored()
	return err == nil && rec.Present && rec.Choice
}

func init() {
	systemLookup := lookupIPv4
	lookupIPv4 = func(ctx context.Context, host string) ([]net.IP, error) {
		if trafficBlockUsesPhysicalDNS() {
			return lookupPhysicalIPv4(ctx, host)
		}
		return systemLookup(ctx, host)
	}
}

func lookupPhysicalIPv4(ctx context.Context, host string) ([]net.IP, error) {
	index, servers, err := physicalDNSServers()
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Control: control.BindToInterface(nil, "", int(index))}
	return queryPhysicalIPv4(ctx, host, index, servers, func(ctx context.Context, network, server string, query *dns.Msg) (*dns.Msg, error) {
		client := dns.Client{Net: network, Dialer: dialer, Timeout: time.Second, UDPSize: 1232}
		answer, _, err := client.ExchangeContext(ctx, query, server)
		return answer, err
	})
}

func physicalDNSServers() (uint32, []netip.Addr, error) {
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return 0, nil, err
	}
	// Rank IPv4 defaults as sing-tun's Windows interface monitor does.
	var best winipcfg.LUID
	var index uint32
	bestMetric := ^uint32(0)
	for _, route := range routes {
		if route.DestinationPrefix.PrefixLength != 0 || route.NextHop.Addr() == netip.AddrFrom4([4]byte{25, 255, 255, 254}) {
			continue
		}
		row, err := route.InterfaceLUID.Interface()
		if err != nil || row.OperStatus != winipcfg.IfOperStatusUp ||
			row.Type == winipcfg.IfTypePropVirtual || row.Type == winipcfg.IfTypeSoftwareLoopback {
			continue
		}
		iface, err := route.InterfaceLUID.IPInterface(windows.AF_INET)
		if err != nil || !iface.Connected || route.Metric+iface.Metric >= bestMetric {
			continue
		}
		best, index, bestMetric = route.InterfaceLUID, row.InterfaceIndex, route.Metric+iface.Metric
	}
	if index == 0 {
		return 0, nil, errors.New("no physical default interface")
	}
	servers, err := best.DNS()
	return index, servers, err
}

type physicalDNSExchange func(ctx context.Context, network, server string, query *dns.Msg) (*dns.Msg, error)

func queryPhysicalIPv4(ctx context.Context, host string, index uint32, servers []netip.Addr, exchange physicalDNSExchange) ([]net.IP, error) {
	name := dns.Fqdn(host)
	if _, ok := dns.IsDomainName(name); !ok {
		return nil, errors.New("invalid server DNS name")
	}
	query := new(dns.Msg)
	query.SetQuestion(name, dns.TypeA)
	var lastErr error
	for _, addr := range servers {
		addr = addr.Unmap()
		if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() {
			continue
		}
		family := "4"
		if addr.Is6() {
			family = "6"
			if addr.IsLinkLocalUnicast() {
				addr = addr.WithZone(strconv.FormatUint(uint64(index), 10))
			}
		}
		target := netip.AddrPortFrom(addr, 53).String()
		answer, err := exchange(ctx, "udp"+family, target, query)
		if err == nil && answer.Truncated {
			answer, err = exchange(ctx, "tcp"+family, target, query)
		}
		if err != nil {
			lastErr = err
			continue
		}
		if answer.Response && !answer.Truncated && answer.Rcode == dns.RcodeSuccess {
			if ips := physicalIPv4Answers(name, answer.Answer); len(ips) != 0 {
				return ips, nil
			}
		}
		lastErr = fmt.Errorf("physical DNS returned no IPv4 address (rcode %d)", answer.Rcode)
	}
	if lastErr == nil {
		lastErr = errors.New("the physical interface has no DNS servers")
	}
	return nil, lastErr
}

func physicalIPv4Answers(name string, records []dns.RR) []net.IP {
	names := map[string]bool{dns.CanonicalName(name): true}
	for changed := true; changed; {
		changed = false
		for _, record := range records {
			if alias, ok := record.(*dns.CNAME); ok && names[dns.CanonicalName(alias.Hdr.Name)] {
				target := dns.CanonicalName(alias.Target)
				if !names[target] {
					names[target], changed = true, true
				}
			}
		}
	}
	var ips []net.IP
	for _, record := range records {
		if ip, ok := record.(*dns.A); ok && names[dns.CanonicalName(ip.Hdr.Name)] {
			ips = append(ips, ip.A)
		}
	}
	return ips
}
