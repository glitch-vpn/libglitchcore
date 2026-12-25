//go:build !no_xray && !no_mihomo

package main

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const sioTCPInfo = 0xd8000027

// tcpInfo is TCP_INFO_v0 of mstcpip.h.
type tcpInfo struct {
	state             int32
	mss               uint32
	connectionTimeMs  uint64
	timestampsEnabled uint8
	rttUs             uint32
	minRttUs          uint32
	bytesInFlight     uint32
	cwnd              uint32
	sndWnd            uint32
	rcvWnd            uint32
	rcvBuf            uint32
	bytesOut          uint64
	bytesIn           uint64
	bytesReordered    uint32
	bytesRetrans      uint32
	fastRetrans       uint32
	dupAcksIn         uint32
	timeoutEpisodes   uint32
	synRetrans        uint8
}

func readSocket(raw syscall.RawConn) (now carried, ok bool) {
	err := raw.Control(func(fd uintptr) {
		var version, returned uint32
		var info tcpInfo
		if windows.WSAIoctl(windows.Handle(fd), sioTCPInfo, (*byte)(unsafe.Pointer(&version)), uint32(unsafe.Sizeof(version)),
			(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), &returned, nil, 0) == nil && info.mss > 0 {
			now = carried{up: info.bytesOut - min(info.bytesOut, uint64(info.bytesRetrans)), down: info.bytesIn, packet: uint64(info.mss)}
			ok = true
		}
	})
	return now, ok && err == nil
}
