package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"

	"github.com/metacubex/sing/common/control"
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
	systemLookup := lookupDevice
	lookupDevice = func(ctx context.Context, host string, record uint16) ([]net.IP, error) {
		if systemResolverIsTunneled() {
			return lookupPhysical(ctx, host, record)
		}
		return systemLookup(ctx, host, record)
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

// lookupPhysical asks the physical interface's own DNS servers and nobody else.
// One that runs on the computer answers like any other, though the kill switch
// may hold the way to its upstream.
func lookupPhysical(ctx context.Context, host string, record uint16) ([]net.IP, error) {
	physical, err := readPhysicalDNS()
	if err != nil {
		return nil, err
	}
	return queryNameServers(ctx, host, record, physical.nameServers())
}

// physicalDNS is the DNS the physical interface was given.
type physicalDNS struct {
	index   uint32
	servers []netip.Addr
}

// readPhysicalDNS reads the machine as it is now; tests replace it.
var readPhysicalDNS = func() (physicalDNS, error) {
	physical, err := physicalDefault()
	if err != nil {
		return physicalDNS{}, err
	}
	servers, err := physical.luid.DNS()
	return physicalDNS{physical.index, servers}, err
}

// outsideDialer binds its sockets to the physical interface. Windows lets such a
// socket reach the computer's own addresses too.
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

// siteLocalIPv6 holds the addresses Windows lists for an adapter that was given
// no IPv6 DNS server. Nothing answers there.
var siteLocalIPv6 = netip.MustParsePrefix("fec0::/10")

// nameServers are the interface's DNS servers in its own order.
func (p physicalDNS) nameServers() []nameServer {
	var servers []nameServer
	for _, addr := range p.servers {
		addr = addr.Unmap()
		if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() || siteLocalIPv6.Contains(addr) {
			continue
		}
		if addr.Is6() && addr.IsLinkLocalUnicast() {
			addr = addr.WithZone(strconv.FormatUint(uint64(p.index), 10))
		}
		servers = append(servers, plainNameServer("udp", netip.AddrPortFrom(addr, 53)))
	}
	return servers
}
