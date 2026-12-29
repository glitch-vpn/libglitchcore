//go:build windows

package core

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

var procGetExtendedTCPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

const (
	tcpTableOwnerPIDConnections = 4
	tcpStateTimeWait            = 11
)

// openConnectionsSublayer holds the filters of the connections older than the
// block that it does not permit: one for each, over every packet the connection
// sends. The connect layers judge such a connection at its next packet, and
// Windows then ends it.
//
// The filters are static objects. They stay when the service ends, are written
// and deleted in the block's own transactions, and go when BFE stops, so none
// is there after Windows restarts, when no such connection is. They name no
// provider, and their sublayer is their own: neither can be deleted while a
// filter names it.
var openConnectionsSublayer = windows.GUID{Data1: 0x6c1c7b00, Data2: 0x0179, Data3: 0x4a6e, Data4: [8]byte{0x91, 0xb0, 0x4e, 0x1d, 0x8a, 0x77, 0xc3, 0x04}}

// heldConnections is the connections holdOpenConnections laid filters for last.
// It is not known once the block has been written since. trafficBlockMu guards it.
type heldConnections struct {
	connections []openConnection
	known       bool
}

var trafficBlockHeldConnections heldConnections

// holdOpenConnections makes the held connections those open now: one that has
// ended is let go, so that its ports are free for a connection the block
// permits. It opens a transaction of its own and is not called from within one.
func holdOpenConnections(spec outsideTunnelSpec) {
	connections, err := connectionsToHold(spec)
	if err == nil {
		if trafficBlockHeldConnections.known && slices.Equal(connections, trafficBlockHeldConnections.connections) {
			return
		}
		err = layOpenConnections(connections)
	}
	if err != nil {
		logfmt.Errorf("[traffic] hold the open connections: %v", err)
		return
	}
	trafficBlockHeldConnections = heldConnections{connections: connections, known: true}
}

func connectionsToHold(spec outsideTunnelSpec) ([]openConnection, error) {
	open, err := readOpenConnections()
	if err != nil {
		return nil, err
	}
	// Read after the connections: a tunnel that comes up in between is known to
	// each of them that runs through it.
	interfaces, err := addressInterfaces()
	if err != nil {
		return nil, err
	}
	connections := connectionsOutsideTunnel(open, spec, windows.GetCurrentProcessId(), interfaces)
	slices.SortFunc(connections, compareOpenConnections)
	return connections, nil
}

// layOpenConnections is replaced by a test, which must not open the engine.
var layOpenConnections = layOpenConnectionsWFP

// layOpenConnectionsWFP reads the choice provider in the same transaction, so
// that nothing is laid after a repair has taken the block away.
func layOpenConnectionsWFP(connections []openConnection) error {
	engine, err := openStaticWFP()
	if err != nil {
		return err
	}
	defer procFwpmEngineClose.Call(uintptr(engine))
	return wfpTxn(engine, func() error {
		block, err := readTrafficBlockProvider(engine)
		if err != nil || !block.Present {
			return err
		}
		return writeOpenConnections(engine, connections)
	})
}

// writeOpenConnectionsWithBlock is part of the block's transaction. A connection
// that cannot be held does not keep the block from being installed.
func writeOpenConnectionsWithBlock(engine windows.Handle, spec outsideTunnelSpec) {
	trafficBlockHeldConnections = heldConnections{}
	connections, err := connectionsToHold(spec)
	if err == nil {
		err = writeOpenConnections(engine, connections)
	}
	if err != nil {
		logfmt.Errorf("[traffic] hold the open connections: %v", err)
	}
}

// writeOpenConnections replaces the filters. The caller holds a WFP transaction.
func writeOpenConnections(engine windows.Handle, connections []openConnection) error {
	if err := deleteOpenConnections(engine); err != nil {
		return err
	}
	if len(connections) == 0 {
		return nil
	}
	name, err := windows.UTF16PtrFromString("GlitchVpnCore open connections")
	if err != nil {
		return err
	}
	layer := &fwpmSubLayer{SubLayerKey: openConnectionsSublayer, DisplayData: fwpmDisplayData{Name: name}, Weight: wfpBlockSubLayerWeight}
	result, _, _ := procFwpmSubLayerAdd.Call(uintptr(engine), uintptr(unsafe.Pointer(layer)), 0)
	runtime.KeepAlive(layer)
	if err := fwpmError("FwpmSubLayerAdd0", result); err != nil {
		return err
	}
	for i, filter := range openConnectionFilters(connections) {
		if err := addTrafficBlockFilter(engine, trafficBlockFilterGUID(trafficBlockGUIDOpen, i), openConnectionsSublayer, filter, 0, nil, nil); err != nil {
			return err
		}
	}
	return nil
}

// deleteOpenConnections needs no count, which another process may have laid: the
// keys are numbered from 0 without a gap.
func deleteOpenConnections(engine windows.Handle) error {
	for i := 0; ; i++ {
		key := trafficBlockFilterGUID(trafficBlockGUIDOpen, i)
		result, _, _ := procFwpmFilterDeleteByKey.Call(uintptr(engine), uintptr(unsafe.Pointer(&key)))
		if status := fwpmStatus(result); status == fwpEFilterNotFound || status == fwpENotFound {
			break
		}
		if err := fwpmError("FwpmFilterDeleteByKey0", result); err != nil {
			return err
		}
	}
	return deleteWFPSublayer(engine, openConnectionsSublayer)
}

func compareOpenConnections(a, b openConnection) int {
	if order := a.Local.Compare(b.Local); order != 0 {
		return order
	}
	return a.Remote.Compare(b.Remote)
}

// readOpenConnections is replaced by a test, so that it holds its own alone.
var readOpenConnections = readTCPConnections

// addressInterfaces names the adapters of each address: one that is down can have
// the same as another.
func addressInterfaces() (map[netip.Addr][]uint64, error) {
	rows, err := winipcfg.GetUnicastIPAddressTable(windows.AF_UNSPEC)
	if err != nil {
		return nil, fmt.Errorf("read the addresses: %w", err)
	}
	interfaces := make(map[netip.Addr][]uint64, len(rows))
	for _, row := range rows {
		address := row.Address.Addr().Unmap().WithZone("")
		interfaces[address] = append(interfaces[address], uint64(row.InterfaceLUID))
	}
	return interfaces, nil
}

func readTCPConnections() ([]openConnection, error) {
	var open []openConnection
	for _, family := range []uint32{windows.AF_INET, windows.AF_INET6} {
		table, err := readTCPTable(family)
		if err != nil {
			return nil, err
		}
		open = append(open, parseTCPTable(table, family == windows.AF_INET6)...)
	}
	return open, nil
}

func readTCPTable(family uint32) ([]byte, error) {
	return readTCPTableOf(family, tcpTableOwnerPIDConnections)
}

func readTCPTableOf(family, class uint32) ([]byte, error) {
	size := uint32(64 << 10)
	for range 5 { // it grows between two calls
		table := make([]byte, size)
		result, _, _ := procGetExtendedTCPTable.Call(uintptr(unsafe.Pointer(&table[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(family), uintptr(class), 0)
		switch windows.Errno(result) {
		case windows.ERROR_SUCCESS:
			return table, nil
		case windows.ERROR_INSUFFICIENT_BUFFER:
			size += 16 << 10
		default:
			return nil, fmt.Errorf("GetExtendedTcpTable: %w", windows.Errno(result))
		}
	}
	return nil, fmt.Errorf("GetExtendedTcpTable: %w", windows.ERROR_INSUFFICIENT_BUFFER)
}

// parseTCPTable reads MIB_TCPTABLE_OWNER_PID or MIB_TCP6TABLE_OWNER_PID. A port
// is the first two bytes of its field, in network order.
func parseTCPTable(table []byte, v6 bool) []openConnection {
	// The offsets of the state, the addresses, the ports and the process.
	size, state, local, localPort, remote, remotePort, process, addr := 24, 0, 4, 8, 12, 16, 20, 4
	if v6 {
		size, state, local, localPort, remote, remotePort, process, addr = 56, 48, 0, 20, 24, 44, 52, 16
	}
	var open []openConnection
	rows := table[4:]
	for range binary.LittleEndian.Uint32(table) {
		if len(rows) < size {
			break
		}
		row := rows[:size]
		rows = rows[size:]
		if binary.LittleEndian.Uint32(row[state:]) == tcpStateTimeWait {
			continue
		}
		endpoint := func(address, port int) netip.AddrPort {
			at, _ := netip.AddrFromSlice(row[address : address+addr])
			return netip.AddrPortFrom(at.Unmap(), binary.BigEndian.Uint16(row[port:]))
		}
		open = append(open, openConnection{
			Local:   endpoint(local, localPort),
			Remote:  endpoint(remote, remotePort),
			Process: binary.LittleEndian.Uint32(row[process:]),
		})
	}
	return open
}
