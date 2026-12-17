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
		if trafficBlockUsesPhysicalDNS() || replaceHoldActive() {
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
		client := dns.Client{Net: network, Dialer: dialer, UDPSize: 1232}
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

// physicalLookupFirstWait is how long a server has for the first question. Each
// further round waits twice as long, so one that always answers late is heard too.
const physicalLookupFirstWait = 500 * time.Millisecond

// physicalLookupLimit bounds a lookup whose caller set no deadline.
const physicalLookupLimit = 3 * time.Second

// queryPhysicalIPv4 asks the servers in turn, and those that stayed silent
// again until ctx ends, as Windows' own client does: a resolver, or a Wi-Fi
// link, can lose a single question. Silence from all of them is errResolverSilent.
func queryPhysicalIPv4(ctx context.Context, host string, index uint32, servers []netip.Addr, exchange physicalDNSExchange) ([]net.IP, error) {
	name := dns.Fqdn(host)
	if _, ok := dns.IsDomainName(name); !ok {
		return nil, errors.New("invalid server DNS name")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, physicalLookupLimit)
		defer cancel()
	}
	query := new(dns.Msg)
	query.SetQuestion(name, dns.TypeA)
	answered := false
	unanswered := physicalDNSTargets(index, servers)
	if len(unanswered) == 0 {
		return nil, errors.New("the physical interface has no DNS servers")
	}
	var lastErr error
	for wait := physicalLookupFirstWait; ; wait *= 2 {
		round := time.After(wait)
		var silent []physicalDNSTarget
		for _, target := range unanswered {
			answer, err := askPhysicalDNS(ctx, wait, target, query, exchange)
			if err != nil {
				lastErr = err
				silent = append(silent, target)
				continue
			}
			answered = true
			if answer.Response && answer.Rcode == dns.RcodeSuccess {
				if ips := physicalIPv4Answers(name, answer.Answer); len(ips) != 0 {
					return ips, nil
				}
			}
			lastErr = fmt.Errorf("physical DNS returned no IPv4 address (rcode %d)", answer.Rcode)
		}
		unanswered = silent
		if len(unanswered) == 0 {
			return nil, lastErr
		}
		// A question that failed at once does not bring the next round forward.
		select {
		case <-round:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			if !answered {
				return nil, fmt.Errorf("%w: %w", errResolverSilent, lastErr)
			}
			return nil, lastErr
		}
	}
}

type physicalDNSTarget struct{ family, address string }

func physicalDNSTargets(index uint32, servers []netip.Addr) []physicalDNSTarget {
	var targets []physicalDNSTarget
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
		targets = append(targets, physicalDNSTarget{family: family, address: netip.AddrPortFrom(addr, 53).String()})
	}
	return targets
}

func askPhysicalDNS(ctx context.Context, wait time.Duration, target physicalDNSTarget, query *dns.Msg, exchange physicalDNSExchange) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	answer, err := exchange(ctx, "udp"+target.family, target.address, query)
	if err == nil && answer.Truncated {
		answer, err = exchange(ctx, "tcp"+target.family, target.address, query)
	}
	if err == nil && answer.Truncated {
		return nil, errors.New("physical DNS answer is truncated")
	}
	return answer, err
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
