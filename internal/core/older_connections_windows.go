//go:build windows

package core

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

var procSetTCPEntry = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("SetTcpEntry")

const (
	tcpTableOwnerPIDListener = 3
	tcpStateDeleteTCB        = 12
)

func endOlderConnectionsOfSystem() (lift func(), err error) {
	luid, err := desktopTunLUID()
	if err != nil {
		return nil, fmt.Errorf("find the tunnel's adapter: %w", err)
	}
	adapter, err := winipcfg.LUID(luid).Interface()
	if err != nil {
		return nil, fmt.Errorf("read the tunnel's adapter: %w", err)
	}
	return endFlowsOf(newOlderChoice(adapter.InterfaceIndex))
}

func endFlowsOf(choice olderChoice) (lift func(), err error) {
	tcpErr := endOlderTCP4(choice)
	lift, flowsErr := endOlderFlows(choice)
	return lift, errors.Join(tcpErr, flowsErr)
}

func endOlderTCP4(choice olderChoice) error {
	connections, err := readOpenConnections()
	if err != nil {
		return err
	}
	ended, failed := 0, 0
	var failure error
	for _, connection := range connections {
		if !connection.Remote.Addr().Is4() || !choice.ends(connection.Process, connection.Local, connection.Remote) {
			continue
		}
		switch err := dropTCP4Connection(connection.Local, connection.Remote); {
		case err == nil:
			ended++
		case !errors.Is(err, windows.ERROR_MR_MID_NOT_FOUND): // else it ended by itself
			failed++
			failure = err
		}
	}
	log.Printf("[older] ended %d TCP connections opened before the VPN", ended)
	if failed > 0 {
		return fmt.Errorf("%d TCP connections stay: %w", failed, failure)
	}
	return nil
}

// dropTCP4Connection is replaced by a test.
var dropTCP4Connection = endTCP4Connection

// endTCP4Connection has Windows drop the connection and reset the other end. It
// needs an administrator, and Windows offers the same for no other protocol.
func endTCP4Connection(local, remote netip.AddrPort) error {
	// MIB_TCPROW: the state, then the address and the port of each end, a port in
	// network order in the first two bytes of its field.
	var row [5]uint32
	fields := unsafe.Slice((*byte)(unsafe.Pointer(&row[0])), unsafe.Sizeof(row))
	row[0] = tcpStateDeleteTCB
	copy(fields[4:], local.Addr().AsSlice())
	binary.BigEndian.PutUint16(fields[8:], local.Port())
	copy(fields[12:], remote.Addr().AsSlice())
	binary.BigEndian.PutUint16(fields[16:], remote.Port())
	if result, _, _ := procSetTCPEntry.Call(uintptr(unsafe.Pointer(&row[0]))); result != 0 {
		return fmt.Errorf("SetTcpEntry: %w", windows.Errno(result))
	}
	return nil
}

// olderChoice tells which flows opened before the tunnel stood are to end, as
// the computer was when it was made.
type olderChoice struct {
	tunnelIndex     uint32
	tunnelAddresses []netip.Addr
	// spared is the core's own process and the app's, whose download of a
	// subscription can be under way.
	spared    []uint32
	listening map[uint16]bool
	// routeTo names the interface Windows would send to the address through.
	routeTo func(netip.Addr) (uint32, error)
	// blind: something of the above could not be read, so nothing is to end.
	blind bool
}

func newOlderChoice(tunnelIndex uint32) olderChoice {
	choice := olderChoice{
		tunnelIndex: tunnelIndex,
		spared:      append(appProcesses.open(), windows.GetCurrentProcessId()),
		listening:   map[uint16]bool{},
		routeTo:     interfaceTowards,
	}
	if err := choice.read(); err != nil {
		logfmt.Errorf("[older] nothing opened before the VPN is ended: %v", err)
		choice.blind = true
	}
	return choice
}

func (c *olderChoice) read() error {
	for _, family := range []uint32{windows.AF_INET, windows.AF_INET6} {
		table, err := readPortTable(procGetExtendedTCPTable, family, tcpTableOwnerPIDListener)
		if err != nil {
			return err
		}
		for _, listener := range parseTCPTable(table, family == windows.AF_INET6) {
			c.listening[listener.Local.Port()] = true
		}
	}
	tunnel, err := winipcfg.LUIDFromIndex(c.tunnelIndex)
	if err != nil {
		return fmt.Errorf("read the tunnel's adapter: %w", err)
	}
	interfaces, err := addressInterfaces()
	if err != nil {
		return err
	}
	for address, at := range interfaces {
		if slices.Contains(at, uint64(tunnel)) {
			c.tunnelAddresses = append(c.tunnelAddresses, address)
		}
	}
	return nil
}

// ends takes an invalid remote for a flow whose other end is not known, and then
// answers by the rest. A port this computer listens on is that of a connection
// that came in, such as a remote desktop's.
func (c olderChoice) ends(pid uint32, local, remote netip.AddrPort) bool {
	address := local.Addr().Unmap().WithZone("")
	if c.blind || slices.Contains(c.spared, pid) || c.listening[local.Port()] ||
		address.IsLoopback() || slices.Contains(c.tunnelAddresses, address) {
		return false
	}
	if !remote.IsValid() {
		return true
	}
	index, err := c.routeTo(remote.Addr())
	return err == nil && index == c.tunnelIndex
}

func interfaceTowards(remote netip.Addr) (uint32, error) {
	var to windows.Sockaddr
	if remote = remote.Unmap(); remote.Is4() {
		to = &windows.SockaddrInet4{Addr: remote.As4()}
	} else {
		to = &windows.SockaddrInet6{Addr: remote.As16()}
	}
	var index uint32
	err := windows.GetBestInterfaceEx(to, &index)
	return index, err
}

// processCounts counts what each process holds open.
type processCounts struct {
	mu     sync.Mutex
	counts map[uint32]int
}

// appProcesses are the processes with an event subscription at the service,
// which the app holds for as long as it runs.
var appProcesses processCounts

func (p *processCounts) add(pid uint32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.counts == nil {
		p.counts = map[uint32]int{}
	}
	p.counts[pid]++
}

func (p *processCounts) remove(pid uint32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.counts[pid]--; p.counts[pid] <= 0 {
		delete(p.counts, pid)
	}
}

func (p *processCounts) open() []uint32 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Collect(maps.Keys(p.counts))
}
