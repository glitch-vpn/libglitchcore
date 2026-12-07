//go:build linux && with_gvisor && !no_mihomo

package core

import (
	"net/netip"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/listener"
	"golang.org/x/sys/unix"
)

func TestMihomoResetRetainsTun(t *testing.T) {
	skipWhereMihomoRaces(t)
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(pair[0]); _ = unix.Close(pair[1]) })
	var x CoreController
	mark, tun, done, err := x.beginStart(&x.mihomoSession, pair[0])
	if err != nil {
		t.Fatal(err)
	}
	links := []string{"vless://11111111-1111-1111-1111-111111111111@127.0.0.1:1?type=tcp&security=none#reset"}
	opts := engineOpts{
		geoAssetsDir: t.TempDir(),
		dns:          dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: []string{"127.0.0.1:1"}},
		probeURL:     "http://127.0.0.1:1/",
	}
	defer applyGeoAssetsDir("")
	defer func() { x.endSessionLoops(); x.mihomoStopLocked() }()
	err = x.mihomoStart(links, tun, opts, mark)
	done()
	if err != nil {
		t.Fatal(err)
	}
	before := listener.GetTunConf()
	if !before.Enable || before.FileDescriptor <= 0 || len(before.Inet4Address) == 0 {
		t.Fatalf("TUN listener did not take the platform fd: %+v", before)
	}
	var device unix.Stat_t
	if err := unix.Fstat(before.FileDescriptor, &device); err != nil {
		t.Fatal(err)
	}
	const host = "reset-fake-ip.example"
	ip, ok := netip.AddrFromSlice(fakeIPFor(t, host).To4())
	if !ok {
		t.Fatal("session did not allocate a fake IP")
	}
	selection, _ := x.serverSelJSON.Load().(string)
	target := mihomoconfig.Target(links)
	old, _ := mihomoProxy(target)
	if old == nil || selection == "" {
		t.Fatal("missing live outbound or session selection")
	}
	x.requestServerConnectionReset()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		fresh, _ := mihomoProxy(target)
		if fresh != nil && fresh != old {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("reset did not install a fresh outbound")
		}
	}
	if after := listener.GetTunConf(); !before.Equal(after) || &before.Inet4Address[0] != &after.Inet4Address[0] {
		t.Fatal("reset replaced the live TUN listener")
	}
	var current unix.Stat_t
	if err := unix.Fstat(before.FileDescriptor, &current); err != nil || current.Dev != device.Dev || current.Ino != device.Ino {
		t.Fatalf("reset did not retain the TUN fd: %v", err)
	}
	if got, _ := x.serverSelJSON.Load().(string); got != selection || x.sessionGen.Load() != mark || !x.mihomoSession.runsSession(mark) {
		t.Fatal("reset did not retain the session state")
	}
	if mapped, _ := resolver.DefaultHostMapper.FindHostByIP(ip); mapped != host {
		t.Fatalf("reset lost the session's fake-IP mapping for %v: %q", ip, mapped)
	}
}
