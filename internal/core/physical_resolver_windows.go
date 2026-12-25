package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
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
		if systemResolverIsTunneled() {
			return lookupPhysical(ctx, host, dns.TypeA)
		}
		return systemLookup(ctx, host)
	}
}

// systemResolverIsTunneled says that Windows' own lookup of a server's name
// would not leave the machine as it should: the kill switch stops it, or a
// tunnel answers it, with a fake address under fake-ip.
func systemResolverIsTunneled() bool {
	return trafficBlockUsesPhysicalDNS() || replaceHoldActive() || tunnelStands()
}

// tunnelStands reports whether a session's tunnel is up, this process's or
// another's: the adapter outlives its sessions, the address does not.
var tunnelStands = func() bool {
	adapter, err := net.InterfaceByName(desktopAdapterName)
	if err != nil {
		return false
	}
	addresses, err := adapter.Addrs()
	return err == nil && slices.ContainsFunc(addresses, func(address net.Addr) bool {
		prefix, ok := address.(*net.IPNet)
		return ok && prefix.IP.Equal(desktopTunnelAddress.AsSlice())
	})
}

func lookupPhysical(ctx context.Context, host string, record uint16) ([]net.IP, error) {
	physical, err := physicalDefault()
	if err != nil {
		return nil, err
	}
	servers, err := physical.luid.DNS()
	if err != nil {
		return nil, err
	}
	dialer, err := outsideDialer()
	if err != nil {
		return nil, err
	}
	return queryPhysical(ctx, host, record, physical.index, servers, func(ctx context.Context, network, server string, query *dns.Msg) (*dns.Msg, error) {
		client := dns.Client{Net: network, Dialer: dialer, UDPSize: 1232}
		return exchangeDNS(ctx, &client, server, query)
	})
}

// outsideDialer binds its sockets to the physical interface.
func outsideDialer() (*net.Dialer, error) {
	physical, err := physicalDefault()
	if err != nil {
		return nil, err
	}
	return &net.Dialer{Control: control.BindToInterface(nil, "", int(physical.index))}, nil
}

// physicalAdapter is the one the machine's own traffic leaves by.
type physicalAdapter struct {
	luid  winipcfg.LUID
	index uint32
	name  string
}

var errNoPhysicalDefault = errors.New("no physical default interface")

// physicalDefault reads the routes as they are now. A machine with no IPv4
// default route leaves by its IPv6 one.
func physicalDefault() (physicalAdapter, error) {
	adapter, err := physicalDefaultFor(windows.AF_INET)
	if errors.Is(err, errNoPhysicalDefault) {
		adapter, err = physicalDefaultFor(windows.AF_INET6)
	}
	return adapter, err
}

// physicalDefaultFor ranks a family's default routes as sing-tun's Windows
// interface monitor does.
func physicalDefaultFor(family winipcfg.AddressFamily) (physicalAdapter, error) {
	return physicalDefaultOn(family, "")
}

func physicalDefaultOn(family winipcfg.AddressFamily, interfaceName string) (physicalAdapter, error) {
	var best physicalAdapter
	routes, err := winipcfg.GetIPForwardTable2(family)
	if err != nil {
		return best, err
	}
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
		if interfaceName != "" && row.Alias() != interfaceName {
			continue
		}
		iface, err := route.InterfaceLUID.IPInterface(family)
		if err != nil || !iface.Connected || route.Metric+iface.Metric >= bestMetric {
			continue
		}
		best = physicalAdapter{luid: route.InterfaceLUID, index: row.InterfaceIndex, name: row.Alias()}
		bestMetric = route.Metric + iface.Metric
	}
	if best.index == 0 {
		return best, errNoPhysicalDefault
	}
	return best, nil
}

// errNotInAnswer: a DNS server answered, and gave no address for the name.
var errNotInAnswer = errors.New("physical DNS returned no address")

type physicalDNSExchange func(ctx context.Context, network, server string, query *dns.Msg) (*dns.Msg, error)

// physicalLookupFirstWait is how long a server has for the first question. Each
// further round waits twice as long, so one that always answers late is heard too.
const physicalLookupFirstWait = 500 * time.Millisecond

// physicalLookupLimit bounds a lookup whose caller set no deadline.
const physicalLookupLimit = 3 * time.Second

// queryPhysical asks the servers for the name's A or AAAA records in turn, and
// those that stayed silent again until ctx ends, as Windows' own client does: a
// resolver, or a Wi-Fi link, can lose a single question. Silence from all of
// them is errResolverSilent.
func queryPhysical(ctx context.Context, host string, record uint16, index uint32, servers []netip.Addr, exchange physicalDNSExchange) ([]net.IP, error) {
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
	query.SetQuestion(name, record)
	var denial error // of the servers that answered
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
			if answer.Response && answer.Rcode == dns.RcodeSuccess {
				if ips := dnsconfig.AnswerIPs(name, answer.Answer); len(ips) != 0 {
					return ips, nil
				}
			}
			denial = fmt.Errorf("%w: no %s record (rcode %d)", errNotInAnswer, dns.TypeToString[record], answer.Rcode)
		}
		unanswered = silent
		if len(unanswered) == 0 {
			return nil, denial
		}
		// A question that failed at once does not bring the next round forward.
		select {
		case <-round:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			if denial == nil {
				return nil, fmt.Errorf("%w: %w", errResolverSilent, lastErr)
			}
			return nil, denial
		}
	}
}

type physicalDNSTarget struct{ family, address string }

// noIPv6DNS holds the servers Windows lists for an interface that has none for
// IPv6. Nobody answers there.
var noIPv6DNS = netip.MustParsePrefix("fec0:0:0:ffff::/64")

func physicalDNSTargets(index uint32, servers []netip.Addr) []physicalDNSTarget {
	var targets []physicalDNSTarget
	for _, addr := range servers {
		addr = addr.Unmap()
		if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() || noIPv6DNS.Contains(addr) {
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
