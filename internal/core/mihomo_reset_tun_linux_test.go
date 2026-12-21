//go:build linux && with_gvisor && !no_mihomo

package core

import (
	"net/netip"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/metacubex/mihomo/component/resolver"
	singtun "github.com/metacubex/sing-tun"
	"golang.org/x/sys/unix"
)

func TestMihomoResetRetainsTun(t *testing.T) {
	skipWhereMihomoRaces(t)
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(pair[0]); _ = unix.Close(pair[1]) })
	platformFd := 0
	open := newTunDevice
	replaceTunDevice(t, func(options singtun.Options) (singtun.Tun, error) {
		platformFd = options.FileDescriptor
		return open(options)
	})
	var x CoreController
	mark, tun, done, err := x.beginStart(engineStart{engine: "mihomo"}, pair[0])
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
	defer x.closeCurrent()
	err = startOnly(&x, "mihomo", links, tun, opts, mark)
	done()
	if err != nil {
		t.Fatal(err)
	}
	if tun.fd >= 0 || platformFd <= 0 {
		t.Fatalf("the tunnel did not take the platform's fd: the start holds %d, the device %d", tun.fd, platformFd)
	}
	standing := x.tunnel
	var device unix.Stat_t
	if err := unix.Fstat(platformFd, &device); err != nil {
		t.Fatal(err)
	}
	const host = "reset-fake-ip.example"
	ip, ok := netip.AddrFromSlice(fakeIPFor(t, host).To4())
	if !ok {
		t.Fatal("session did not allocate a fake IP")
	}
	session := x.current.Load()
	selection, _ := session.serverSelJSON.Load().(string)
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
	if x.tunnel != standing {
		t.Fatal("reset replaced the tunnel")
	}
	var current unix.Stat_t
	if err := unix.Fstat(platformFd, &current); err != nil || current.Dev != device.Dev || current.Ino != device.Ino {
		t.Fatalf("reset did not retain the TUN fd: %v", err)
	}
	if got, _ := session.serverSelJSON.Load().(string); got != selection || x.current.Load() != session || session.over.Load() {
		t.Fatal("reset did not retain the session state")
	}
	if mapped, _ := resolver.DefaultHostMapper.FindHostByIP(ip); mapped != host {
		t.Fatalf("reset lost the session's fake-IP mapping for %v: %q", ip, mapped)
	}
}
