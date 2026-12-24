//go:build windows && wfpblock && !with_tun2socks

package core

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	tun "github.com/metacubex/sing-tun"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// packetTun is an adapter whose far side is the test.
type packetTun struct {
	device tun.WinTun
	luid   winipcfg.LUID
	left   chan []byte
}

func openPacketTun(t *testing.T, name string, addresses ...string) *packetTun {
	t.Helper()
	options := tun.Options{Name: name, MTU: 1500, DNSMode: tun.DNSModeDisabled}
	for _, address := range addresses {
		prefix := netip.MustParsePrefix(address)
		if prefix.Addr().Is4() {
			options.Inet4Address = append(options.Inet4Address, prefix)
		} else {
			options.Inet6Address = append(options.Inet6Address, prefix)
		}
	}
	device, err := tun.New(options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = device.Close() })
	link, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	luid, err := winipcfg.LUIDFromIndex(uint32(link.Index))
	if err != nil {
		t.Fatal(err)
	}
	adapter := &packetTun{device: device, luid: luid, left: make(chan []byte, 256)}
	go func() {
		for {
			packet := make([]byte, 2048)
			n, err := device.Read(packet)
			if err != nil {
				return
			}
			select {
			case adapter.left <- packet[:n]:
			default:
			}
		}
	}()
	return adapter
}

// waitLeft is the next packet to the site that left by the adapter.
func (p *packetTun) waitLeft(site netip.Addr, wait time.Duration) []byte {
	deadline := time.After(wait)
	for {
		select {
		case packet := <-p.left:
			if to := packetAddresses(packet)[1]; to == site {
				return packet
			}
		case <-deadline:
			return nil
		}
	}
}

func packetAddresses(packet []byte) [2]netip.Addr {
	at, size := 12, 4
	if packet[0]>>4 == 6 {
		at, size = 8, 16
	}
	from, _ := netip.AddrFromSlice(packet[at : at+size])
	to, _ := netip.AddrFromSlice(packet[at+size : at+2*size])
	return [2]netip.Addr{from, to}
}

// answerTo turns a UDP packet around, so its checksums stay right. A peer other
// than 0 is added to the port it comes from and taken off the first two
// bytes of the data.
func answerTo(packet []byte, peer uint16) []byte {
	answer := append([]byte(nil), packet...)
	at, size, udp := 12, 4, int(packet[0]&15)*4
	if packet[0]>>4 == 6 {
		at, size, udp = 8, 16, 40
	}
	copy(answer[at:], packet[at+size:at+2*size])
	copy(answer[at+size:], packet[at:at+size])
	copy(answer[udp:], packet[udp+2:udp+4])
	copy(answer[udp+2:], packet[udp:udp+2])
	for offset, change := range map[int]uint16{udp: peer, udp + 8: -peer} {
		binary.BigEndian.PutUint16(answer[offset:], binary.BigEndian.Uint16(answer[offset:])+change)
	}
	return answer
}

// Real packets under the switch's rules for the tunnel: what comes in through
// it reaches its program though the rules were laid a moment ago, from the peer
// asked and from one that was not, and what a program sends from the tunnel's
// address leaves by the tunnel or not at all. The block holds two
// documentation networks alone, so nothing else on the machine is held.
func TestWFPTunnelRulesOnRealPackets(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated process")
	}
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Windows Firewall lets in only what was asked for.
	const rule = "Glitch core packet test"
	if out, err := exec.Command("netsh", "advfirewall", "firewall", "add", "rule", "name="+rule, "dir=in", "action=allow", "program="+program).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+rule).Run() })

	tunnel := openPacketTun(t, "Glitch test tunnel", "198.18.77.1/30", "fdfe:dcba:77::1/126")
	outside := openPacketTun(t, "Glitch test outside", "198.18.78.1/30", "fdfe:dcba:78::1/126")
	for _, family := range []struct {
		name          string
		family        winipcfg.AddressFamily
		network       string
		tunnelAddress string
		tunnelGateway string
		outsideHop    string
	}{
		{"IPv4", windows.AF_INET, "203.0.113.0/24", "198.18.77.1", "198.18.77.2", "198.18.78.2"},
		{"IPv6", windows.AF_INET6, "2001:db8:77::/64", "fdfe:dcba:77::1", "fdfe:dcba:77::2", "fdfe:dcba:78::2"},
	} {
		t.Run(family.name, func(t *testing.T) {
			network := netip.MustParsePrefix(family.network)
			site := network.Addr().Next()
			for _, adapter := range []*packetTun{tunnel, outside} {
				link, err := adapter.luid.IPInterface(family.family)
				if err != nil {
					t.Fatal(err)
				}
				link.ForwardingEnabled, link.WeakHostSend = true, true // the rules alone decide
				if err := link.Set(); err != nil {
					t.Fatal(err)
				}
			}
			route := func(adapter *packetTun, hop string) {
				t.Helper()
				if err := adapter.luid.AddRoute(network, netip.MustParseAddr(hop), 0); err != nil {
					t.Fatal(err)
				}
			}
			route(tunnel, family.tunnelGateway)

			var filters []outsideTunnelFilter
			for _, filter := range outsideTunnelFilters(outsideTunnelSpec{TunLUID: uint64(tunnel.luid)}) {
				switch {
				case strings.HasPrefix(filter.Name, "permit tunnel"), filter.Name == "block tunnel astray":
				case filter.Name == "block all" && strings.HasSuffix(filter.Layer, family.name[3:]):
					filter.Conditions = []outsideTunnelCondition{{Field: "remoteAddr", Text: family.network}}
				default:
					continue
				}
				filters = append(filters, filter)
			}
			lift := func() {}
			defer func() { lift() }()
			lay := func() {
				t.Helper()
				next, err := layDynamicFilters(filters)
				if err != nil {
					t.Fatal(err)
				}
				lift()
				lift = next
			}

			socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(family.tunnelAddress)})
			if err != nil {
				t.Fatal(err)
			}
			defer socket.Close()
			ask := func() error {
				_, err := socket.WriteToUDPAddrPort([]byte{0x40, 0, 1, 2}, netip.AddrPortFrom(site, 9))
				return err
			}
			hear := func(what string, packet []byte) {
				t.Helper()
				if _, err := tunnel.device.Write(packet); err != nil {
					t.Fatal(err)
				}
				_ = socket.SetReadDeadline(time.Now().Add(2 * time.Second))
				if _, _, err := socket.ReadFromUDP(make([]byte, 64)); err != nil {
					t.Errorf("%s did not reach the program: %v", what, err)
				}
			}

			var asked []byte
			for deadline := time.Now().Add(15 * time.Second); asked == nil && time.Now().Before(deadline); {
				_ = ask() // an address just given takes a moment
				asked = tunnel.waitLeft(site, 500*time.Millisecond)
			}
			if asked == nil {
				t.Fatal("nothing left by the tunnel")
			}
			hear("an answer without the rules", answerTo(asked, 0))
			for i := range uint16(5) {
				lay()
				hear("the first packet after the rules were laid", answerTo(asked, 0))
				hear("a packet from a peer not asked", answerTo(asked, i+1))
			}
			for len(tunnel.left) > 0 {
				<-tunnel.left
			}
			if err := ask(); err != nil || tunnel.waitLeft(site, 2*time.Second) == nil {
				t.Errorf("a question did not leave by the tunnel: %v", err)
			}

			if err := tunnel.luid.DeleteRoute(network, netip.MustParseAddr(family.tunnelGateway)); err != nil {
				t.Fatal(err)
			}
			route(outside, family.outsideHop)
			for range 10 {
				_ = ask()
				time.Sleep(50 * time.Millisecond)
			}
			if outside.waitLeft(site, time.Second) != nil {
				t.Error("a packet with the tunnel's address left by another adapter")
			}
			lift()
			lift = func() {}
			_ = ask()
			if outside.waitLeft(site, 2*time.Second) == nil {
				t.Error("the other adapter carries nothing without the rules, so the check above shows nothing")
			}

			if err := keepAddressInside(tunnel.luid); err != nil {
				t.Fatal(err)
			}
			for len(outside.left) > 0 {
				<-outside.left
			}
			_ = ask()
			if outside.waitLeft(site, time.Second) != nil {
				t.Error("a packet left by another adapter though the tunnel's address is kept inside")
			}
		})
	}
}
