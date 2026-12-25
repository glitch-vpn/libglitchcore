//go:build with_gvisor && !no_mihomo && !no_xray && !with_tun2socks

package core

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/gvisor/pkg/tcpip/link/pipe"
	"github.com/metacubex/gvisor/pkg/tcpip/stack"
	tun "github.com/metacubex/sing-tun"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
)

// scannedServer is a server whose connections are left hanging as an app's scan
// of the network leaves them.
type scannedServer struct {
	link    string
	flows   int
	reached *atomic.Int32
	release func() // lets go of every connection
}

// Whatever an app's scan left at the server, a stop ends within seconds, also
// one pressed as the core resets its connections to the server.
func TestMihomoStop_DoesNotWaitForWhatAScanLeft(t *testing.T) {
	servers := map[string]func(t *testing.T) scannedServer{
		"dials under way":    silentSocks,
		"unanswered uploads": silentXHTTP,
	}
	for name, start := range servers {
		for _, resetting := range []bool{false, true} {
			t.Run(name+map[bool]string{true: ", resetting"}[resetting], func(t *testing.T) {
				server := start(t)
				x, apps := startMihomoTunnelTo(t, server.link)
				uploadThrough(t, apps, server)
				if resetting {
					shuts := mihomoGate.wait()
					x.requestServerConnectionReset()
					waitFor(t, "the reset", func() bool { return mihomoGate.shutSince(shuts) })
				}

				stopped := make(chan struct{})
				go func() {
					x.closeCurrent()
					close(stopped)
				}()
				select {
				case <-stopped:
				case <-time.After(3 * time.Second):
					t.Error("the stop still waits after 3s")
					server.release()
					<-stopped
				}
			})
		}
	}
}

// uploadThrough opens the server's flows and uploads over each until the server
// takes no more.
func uploadThrough(t *testing.T, apps *stack.Stack, server scannedServer) {
	t.Helper()
	var taken atomic.Int64
	for port := range server.flows {
		conn, err := dialTunTCP(t, apps, netip.AddrPortFrom(tunTestDest, uint16(1000+port)))
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			defer conn.Close()
			upload := make([]byte, 16<<10)
			for {
				n, err := conn.Write(upload)
				taken.Add(int64(n))
				if err != nil {
					return
				}
			}
		}()
	}
	waitFor(t, "every flow at the server", func() bool { return int(server.reached.Load()) >= server.flows })
	waitFor(t, "the uploads to stand", func() bool {
		before := taken.Load()
		time.Sleep(200 * time.Millisecond)
		return taken.Load() == before
	})
}

func startMihomoTunnelTo(t *testing.T, link string) (x *CoreController, apps *stack.Stack) {
	t.Helper()
	skipWhereMihomoRaces(t)
	coreSide, appSide := pipe.New("", "", tunTestMTU)
	replaceTunDevice(t, func(tun.Options) (tun.Tun, error) { return &pipeTun{ep: coreSide}, nil })
	x = newMihomoSessionController(t)
	t.Cleanup(func() { applyGeoAssetsDir("") })
	err := startOnly(x, "mihomo", []string{link}, &tunCopy{fd: -1}, engineOpts{
		dns:          dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: []string{"127.0.0.1:1"}},
		probeURL:     "http://127.0.0.1:1/",
		geoAssetsDir: mihomoSessionHome(t),
	}, x.sessionGen.Load())
	if err != nil {
		t.Fatal(err)
	}
	return x, tunApps(t, appSide)
}

// silentSocks takes connections and answers none.
func silentSocks(t *testing.T) scannedServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	reached := new(atomic.Int32)
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			reached.Add(1)
			go func() {
				defer client.Close()
				_, _ = io.Copy(io.Discard, client)
			}()
		}
	}()
	return scannedServer{"socks5://" + listener.Addr().String(), 200, reached, func() {}}
}

const scannedServerUser = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@"

// silentXHTTP opens every download and answers no upload, which mihomo's close
// of a flow waits a second for.
func silentXHTTP(t *testing.T) scannedServer {
	t.Helper()
	reached := new(atomic.Int32)
	server := newHTTP2Server(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			reached.Add(1)
		} else {
			_ = http.NewResponseController(w).Flush()
		}
		<-r.Context().Done()
	})
	server.Start()
	t.Cleanup(func() { server.CloseClientConnections(); server.Close() })
	link := scannedServerUser + server.Listener.Addr().String() + "?security=none&type=xhttp&mode=packet-up&path=%2Fup#t"
	return scannedServer{link, 20, reached, server.CloseClientConnections}
}

func newHTTP2Server(handler http.HandlerFunc) *httptest.Server {
	server := httptest.NewUnstartedServer(handler)
	server.Config.Protocols = new(http.Protocols)
	server.Config.Protocols.SetUnencryptedHTTP2(true)
	return server
}
