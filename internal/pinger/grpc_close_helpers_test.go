package pinger

import (
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func grpcLink(port int) string {
	return fmt.Sprintf("vless://b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:%d?security=none&type=grpc&serviceName=svc", port)
}

func acceptAndDrop(t testing.TB) (*atomic.Int32, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var dials atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			_ = conn.Close()
		}
	}()
	return &dials, ln.Addr().(*net.TCPAddr).Port
}

// acceptAndHold accepts and leaves each connection open until the client closes it.
func acceptAndHold(t testing.TB) (dials, closed *atomic.Int32, port int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	dials = &atomic.Int32{}
	closed = &atomic.Int32{}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			go func() {
				defer conn.Close()
				buf := make([]byte, 1)
				for {
					if _, err := conn.Read(buf); err != nil {
						closed.Add(1)
						return
					}
				}
			}()
		}
	}()
	return dials, closed, ln.Addr().(*net.TCPAddr).Port
}

// dialsDuring waits out connections already in flight, then counts new ones.
func dialsDuring(dials *atomic.Int32, settle, window time.Duration) int32 {
	time.Sleep(settle)
	base := dials.Load()
	time.Sleep(window)
	return dials.Load() - base
}
