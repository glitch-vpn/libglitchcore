//go:build windows && wfpblock

package core

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The test touches the connections it opened itself and no other. Its name is
// the one the job with an administrator's rights runs.
func TestWFPJobEndsATCP4Connection(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated process")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	open := func() (near, far net.Conn) {
		t.Helper()
		near, err := net.Dial("tcp4", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { near.Close() })
		far, err = listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { far.Close() })
		return near, far
	}
	ended, endedFar := open()
	kept, keptFar := open()

	local, remote := ended.LocalAddr().(*net.TCPAddr).AddrPort(), ended.RemoteAddr().(*net.TCPAddr).AddrPort()
	if err := endTCP4Connection(local, remote); err != nil {
		t.Fatal(err)
	}
	// Neither end sends anything.
	for name, conn := range map[string]net.Conn{"near": ended, "far": endedFar} {
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("the %s end of the connection was not told: %v", name, err)
		}
	}
	if err := endTCP4Connection(local, remote); !errors.Is(err, windows.ERROR_MR_MID_NOT_FOUND) {
		t.Errorf("a connection that is gone gives %v", err)
	}

	if _, err := kept.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	keptFar.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := keptFar.Read(make([]byte, 1)); err != nil {
		t.Errorf("the other connection was ended too: %v", err)
	}
}
