//go:build with_gvisor && (!no_mihomo || (!no_xray && !with_tun2socks))

package core

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/metacubex/gvisor/pkg/buffer"
	"github.com/metacubex/gvisor/pkg/tcpip/stack"
	tun "github.com/metacubex/sing-tun"
	"golang.org/x/sys/unix"
)

func TestTunnelCloseProtectsReusedDescriptor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store")
	before := bytes.Repeat([]byte{0xa5}, 4096)
	if err := os.WriteFile(path, before, 0600); err != nil {
		t.Fatal(err)
	}
	store, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte("reply"))})
	defer packet.DecRef()
	x := new(CoreController)
	for range 20 {
		pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		platform, err := copyRequestTun(pair[0])
		if err != nil {
			t.Fatal(err)
		}
		fd := platform.fd
		if err := x.claimTunnel(tunnelSpec{mtu: tunTestMTU}, platform); err != nil {
			t.Fatal(err)
		}
		if err := x.tunnel.open(&namedSession{}); err != nil {
			t.Fatal(err)
		}
		platform.release()
		device := x.tunnel.device.(tun.GVisorTun)
		// Revoke can release the platform's copy while the stack is still writing.
		if err := unix.Close(pair[0]); err != nil {
			t.Fatal(err)
		}
		if _, err := device.WritePacket(packet); err != nil {
			t.Fatal(err)
		}
		x.closeTunnel()
		// Another goroutine can briefly take fd. Never dup over its file.
		for attempts := 0; ; attempts++ {
			reused, err := unix.FcntlInt(store.Fd(), unix.F_DUPFD_CLOEXEC, fd)
			if err != nil {
				t.Fatal(err)
			}
			if reused == fd {
				break
			}
			_ = unix.Close(reused)
			if attempts == 100 {
				t.Fatalf("tunnel descriptor %d still in use", fd)
			}
			time.Sleep(10 * time.Millisecond)
		}
		if _, err := device.WritePacket(packet); err == nil {
			t.Error("closed device accepted a reply")
		}
		if err := unix.Close(fd); err != nil {
			t.Fatal(err)
		}
		if err := unix.Close(pair[1]); err != nil {
			t.Fatal(err)
		}
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Fatalf("reply in store: % x", after[:16])
		}
	}
}
