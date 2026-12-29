//go:build windows && wfpblock && !with_tun2socks

package core

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// Real packets of flows older than the blocks, on an adapter of the test's own:
// the sockets named send nothing more past the tunnel and the connection named
// ends, the others and the local network go on, and after the lift nothing stands. Only
// this process's ports are named, so nothing else on the machine is blocked.
func TestWFPOlderFlowsAreBlockedUntilTheLift(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated process")
	}
	outside := openPacketTun(t, "Glitch test uplink", "198.18.79.1/30", "fdfe:dcba:79::1/126")
	uplinks := []netip.Addr{netip.MustParseAddr("198.18.79.1"), netip.MustParseAddr("fdfe:dcba:79::1")}
	route := func(network, hop string) {
		t.Helper()
		if err := outside.luid.AddRoute(netip.MustParsePrefix(network), netip.MustParseAddr(hop), 0); err != nil {
			t.Fatal(err)
		}
	}
	block := func(ports ...uint16) (lift func()) {
		t.Helper()
		lift, err := blockOlderFlows(uplinks, func(process uint32, local, _ netip.AddrPort) bool {
			return process == uint32(os.Getpid()) && slices.Contains(ports, local.Port())
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(lift)
		return lift
	}
	// leaves is whether what send sends to the site is seen on the adapter.
	leaves := func(site netip.Addr, text string, send func([]byte)) bool {
		for range 5 {
			send([]byte(text))
			for deadline := time.Now().Add(300 * time.Millisecond); time.Now().Before(deadline); {
				if packet := outside.waitLeft(site, time.Until(deadline)); bytes.Contains(packet, []byte(text)) {
					return true
				}
			}
		}
		return false
	}

	for _, family := range []struct {
		name, network, hop, local, localNetwork string
	}{
		{"udp4", "198.51.100.0/24", "198.18.79.2", "198.18.79.1", "10.233.77.0/24"},
		{"udp6", "2001:db8:79::/64", "fdfe:dcba:79::2", "fdfe:dcba:79::1", "fdfe:dcba:7a::/64"},
	} {
		t.Run(family.name, func(t *testing.T) {
			route(family.network, family.hop)
			route(family.localNetwork, family.hop)
			site := netip.MustParsePrefix(family.network).Addr().Next()
			neighbour := netip.MustParsePrefix(family.localNetwork).Addr().Next()
			connect := func() (*net.UDPConn, uint16, func([]byte)) {
				t.Helper()
				var socket *net.UDPConn
				var err error
				for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(500 * time.Millisecond) {
					socket, err = net.DialUDP(family.name, nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(site, 9)))
					if err == nil || time.Now().After(deadline) {
						break // an address just given takes a moment
					}
				}
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = socket.Close() })
				return socket, socket.LocalAddr().(*net.UDPAddr).AddrPort().Port(), func(data []byte) { _, _ = socket.Write(data) }
			}
			_, olderPort, older := connect()
			_, _, other := connect()
			bound, err := net.ListenUDP(family.name, &net.UDPAddr{IP: net.ParseIP(family.local)})
			if err != nil {
				t.Fatal(err)
			}
			defer bound.Close()
			boundTo := func(to netip.Addr) func([]byte) {
				return func(data []byte) { _, _ = bound.WriteToUDPAddrPort(data, netip.AddrPortFrom(to, 9)) }
			}
			expect := func(moment string, want bool, to netip.Addr, send func([]byte)) {
				t.Helper()
				if got := leaves(to, moment, send); got != want {
					t.Errorf("%s: leaves %t, want %t", moment, got, want)
				}
			}
			expect("connected, before", true, site, older)
			expect("bound, before", true, site, boundTo(site))
			lift := block(olderPort, bound.LocalAddr().(*net.UDPAddr).AddrPort().Port())
			expect("connected, blocked", false, site, older)
			expect("bound, blocked", false, site, boundTo(site))
			expect("bound, to the local network", true, neighbour, boundTo(neighbour))
			expect("another socket", true, site, other)
			_, _, later := connect()
			expect("a socket opened later", true, site, later)
			lift()
			expect("connected, after the lift", true, site, older)
		})
	}

	t.Run("tcp6", func(t *testing.T) {
		route("2001:db8:7a::/64", "fdfe:dcba:79::2")
		site := netip.MustParseAddrPort("[2001:db8:7a::1]:443")
		connect := func() net.Conn {
			t.Helper()
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			answered := make(chan struct{})
			go func() {
				defer close(answered)
				for ctx.Err() == nil {
					packet := outside.waitLeft(site.Addr(), 200*time.Millisecond)
					if len(packet) >= 60 && packet[6] == windows.IPPROTO_TCP && packet[53]&0x3f == 0x02 {
						_, _ = outside.device.Write(acceptConnection(packet))
						return
					}
				}
			}()
			dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("fdfe:dcba:79::1")}}
			connection, err := dialer.DialContext(ctx, "tcp6", site.String())
			cancel()
			<-answered
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = connection.Close() })
			return connection
		}
		writes := func(connection net.Conn) func([]byte) {
			return func(data []byte) { _, _ = connection.Write(data) }
		}
		older, other := connect(), connect()
		block(older.LocalAddr().(*net.TCPAddr).AddrPort().Port())
		_, _ = older.Write([]byte("the older connection"))
		_ = older.SetReadDeadline(time.Now().Add(30 * time.Second))
		if _, err := older.Read(make([]byte, 1)); errors.Is(err, os.ErrDeadlineExceeded) {
			t.Error("the older connection was not ended at its next packet")
		}
		if !leaves(site.Addr(), "another connection", writes(other)) {
			t.Error("another connection to the same site sends nothing, so the check above shows nothing")
		}
	})
}

// acceptConnection is the far end's SYN-ACK to an IPv6 SYN.
func acceptConnection(syn []byte) []byte {
	answer := make([]byte, 60)
	answer[0], answer[5], answer[6], answer[7] = 0x60, 20, windows.IPPROTO_TCP, 64
	copy(answer[8:24], syn[24:40])
	copy(answer[24:40], syn[8:24])
	segment := answer[40:]
	copy(segment[0:2], syn[42:44])
	copy(segment[2:4], syn[40:42])
	binary.BigEndian.PutUint32(segment[4:], 1)
	binary.BigEndian.PutUint32(segment[8:], binary.BigEndian.Uint32(syn[44:])+1)
	segment[12], segment[13] = 5<<4, 0x12
	binary.BigEndian.PutUint16(segment[14:], 65535)
	// The pseudo-header is the addresses, the length and the protocol.
	sum := uint32(len(segment) + windows.IPPROTO_TCP)
	for at := 8; at < len(answer); at += 2 {
		sum += uint32(binary.BigEndian.Uint16(answer[at:]))
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	binary.BigEndian.PutUint16(segment[16:], ^uint16(sum))
	return answer
}
