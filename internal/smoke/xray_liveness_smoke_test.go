//go:build integration && !no_xray

package smoke

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
)

// answeringExit is a SOCKS5 server on loopback standing for an exit whose own
// side answers: it replies success to every CONNECT and relays nothing (a
// black hole), or relays and refuses a destination it cannot reach.
func answeringExit(t *testing.T, blackhole bool) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer client.Close()
				head := make([]byte, 262)
				if _, err := io.ReadFull(client, head[:2]); err != nil {
					return
				}
				_, _ = io.ReadFull(client, head[:head[1]])
				_, _ = client.Write([]byte{5, 0})
				if _, err := io.ReadFull(client, head[:4]); err != nil || head[3] != 1 && head[3] != 3 {
					return
				}
				var host string
				if head[3] == 1 {
					_, _ = io.ReadFull(client, head[:4])
					host = net.IP(head[:4]).String()
				} else {
					_, _ = io.ReadFull(client, head[:1])
					length := int(head[0])
					_, _ = io.ReadFull(client, head[:length])
					host = string(head[:length])
				}
				_, _ = io.ReadFull(client, head[:2])
				port := binary.BigEndian.Uint16(head[:2])
				if blackhole {
					_, _ = client.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
					_, _ = io.Copy(io.Discard, client)
					return
				}
				upstream, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))), 5*time.Second)
				if err != nil {
					_, _ = client.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				defer upstream.Close()
				_, _ = client.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(upstream, client); done <- struct{}{} }()
				go func() { _, _ = io.Copy(client, upstream); done <- struct{}{} }()
				<-done
			}()
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

// An exit that answers the proxy handshake but reaches nothing is a lost link:
// the replies xray reads from it for a probe are not the tunnel carrying data.
func TestSmoke_XrayExitThatAnswersButReachesNothingReadsDown(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedURL := "http://" + closed.Addr().String() + "/generate_204"
	_ = closed.Close()
	for name, exit := range map[string]struct {
		blackhole bool
		probeURL  string
	}{
		"upstream refuses":     {false, closedURL},
		"upstream black holed": {true, "http://203.0.113.1/generate_204"},
	} {
		t.Run(name, func(t *testing.T) {
			core.Initialize()
			ev := captureEvents(t)
			link := fmt.Sprintf("socks://127.0.0.1:%d#exit", answeringExit(t, exit.blackhole))
			startEngineInProxyMode(t, "xray", link, map[string]string{
				"probeUrl":                 exit.probeURL,
				"resolveExternalIp":        "0",
				"livenessIntervalSec":      "10",
				"livenessProbeTimeoutSec":  "2",
				"livenessQuickIntervalSec": "1",
				"livenessSilenceSec":       "1",
				"livenessStallSec":         "1",
			}, nil)
			ev.waitFor(t, core.EngineConnected, 30*time.Second)
			core.StartStats(time.Second)
			t.Cleanup(func() { core.StopStats() })
			for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
				for _, stats := range ev.all(core.StatsEvent) {
					if strings.Contains(stats, `"linkUp":false`) {
						return
					}
				}
			}
			t.Fatal("the link did not read down in 30 s of probes that reach nothing")
		})
	}
}
