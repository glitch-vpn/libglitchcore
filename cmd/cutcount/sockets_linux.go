//go:build !no_xray && !no_mihomo

package main

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func readSocket(raw syscall.RawConn) (now carried, ok bool) {
	err := raw.Control(func(fd uintptr) {
		if info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); err == nil {
			now = carried{up: info.Bytes_sent - min(info.Bytes_sent, info.Bytes_retrans), down: info.Bytes_received,
				upPackets: uint64(info.Data_segs_out), downPackets: uint64(info.Data_segs_in)}
			ok = true
		}
	})
	return now, ok && err == nil
}
