//go:build with_gvisor && !no_mihomo && !no_xray && !with_tun2socks

package core

import (
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/gvisor/pkg/tcpip/link/pipe"
	"github.com/metacubex/gvisor/pkg/tcpip/stack"
	C "github.com/metacubex/mihomo/constant"
	tun "github.com/metacubex/sing-tun"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

// scannedServer is a server whose connections are left hanging as an app's scan
// of the network leaves them.
type scannedServer struct {
	link    string
	flows   int
	reached *atomic.Int32
	release func()        // lets go of every connection
	limit   time.Duration // for a stop, below what the server can hold one for
}

// Whatever an app's scan left at the server, a stop ends within seconds, also
// one pressed as the core resets its connections to the server.
func TestMihomoStop_DoesNotWaitForWhatAScanLeft(t *testing.T) {
	servers := map[string]func(t *testing.T) scannedServer{
		"dials under way":      silentSocks,
		"unanswered uploads":   silentXHTTP,
		"a clogged connection": cloggedGRPC,
		"clogged WebSockets":   cloggedWebSocket,
	}
	for name, start := range servers {
		for _, resetting := range []bool{false, true} {
			t.Run(name+map[bool]string{true: ", resetting"}[resetting], func(t *testing.T) {
				server := start(t)
				x, apps := startMihomoTunnelTo(t, server.link)
				uploadThrough(t, apps, server)
				askExitAddress(t, x)
				if resetting {
					shuts := mihomoGate.wait()
					x.requestServerConnectionReset()
					waitFor(t, "the reset", func() bool { return mihomoGate.shutSince(shuts) })
				}

				stopped, asked := make(chan struct{}), time.Now()
				go func() {
					x.closeCurrent()
					close(stopped)
				}()
				select {
				case <-stopped:
					t.Logf("the stop took %v", time.Since(asked))
				case <-time.After(server.limit):
					t.Errorf("the stop still waits after %v", server.limit)
					server.release()
					<-stopped
				}
			})
		}
	}
}

// A start of the other engine waits for the stop before it.
func TestXrayStart_FollowsAMihomoStopOverACloggedConnection(t *testing.T) {
	server := cloggedGRPC(t)
	x, apps := startMihomoTunnelTo(t, server.link)
	uploadThrough(t, apps, server)
	port, _ := loopbackProxyPort(t)
	proxyPort, _ := strconv.Atoi(port)

	started := make(chan error, 1)
	go func() {
		x.closeCurrent()
		started <- startOnly(x, "xray", []string{"socks5://127.0.0.1:1"}, &tunCopy{fd: -1}, engineOpts{proxyPort: proxyPort}, x.sessionGen.Load())
	}()
	select {
	case err := <-started:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Error("the start still waits after 20s")
		server.release()
		<-started
	}
}

// A flow whose dial failed is dialled again over the outbound it began with,
// which a reset may have closed since.
func TestMihomoReset_LeavesNoConnectionOfAnOutboundItClosed(t *testing.T) {
	skipWhereMihomoRaces(t)
	mihomoTestHome(t)
	t.Cleanup(mihomoTeardown)
	var opened atomic.Int32
	server := newHTTP2Server(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).Flush()
		_, _ = io.Copy(io.Discard, r.Body)
	})
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			opened.Add(1)
		}
	}
	server.Start()
	t.Cleanup(func() { server.CloseClientConnections(); server.Close() })
	links := []string{scannedServerUser + server.Listener.Addr().String() + "?security=none&type=grpc&serviceName=up#t"}
	run := runningMihomo(t, mihomoTeardownConfig)
	var err error
	run.raw, err = mihomoconfig.BuildRawConfig(links, mihomoconfig.Inbound{MixedPort: 7890}, mihomoconfig.Options{}, routing.Profile{})
	if err != nil {
		t.Fatal(err)
	}
	run.exit = mihomoconfig.ProxyNames(links)
	if run.config, err = run.parse(); err != nil {
		t.Fatal(err)
	}
	closed := run.config.Proxies[run.exit[0]]

	run.resetConnections()
	_, err = closed.DialContext(t.Context(), &C.Metadata{NetWork: C.TCP, Type: C.TUN, SrcIP: netip.MustParseAddr("198.18.0.1"), Host: "target.test", DstPort: 80})

	if !errors.Is(err, errSessionEnded) {
		t.Errorf("the dial = %v, want it refused", err)
	}
	time.Sleep(300 * time.Millisecond)
	if n := opened.Load(); n != 0 {
		t.Errorf("%d connections opened to the server", n)
	}
}

// uploadThrough opens the server's flows and, once each is there, uploads over
// all of them until the server takes no more.
func uploadThrough(t *testing.T, apps *stack.Stack, server scannedServer) {
	t.Helper()
	var taken atomic.Int64
	everyFlowThere := make(chan struct{})
	for port := range server.flows {
		conn, err := dialTunTCP(t, apps, netip.AddrPortFrom(tunTestDest, uint16(1000+port)))
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			defer conn.Close()
			upload := make([]byte, 16<<10)
			_, _ = conn.Write(upload[:1])
			select {
			case <-everyFlowThere:
			case <-t.Context().Done():
				return
			}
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
	close(everyFlowThere)
	waitFor(t, "the uploads to stand", func() bool {
		before := taken.Load()
		time.Sleep(200 * time.Millisecond)
		return taken.Load() == before
	})
}

// askExitAddress leaves the echo of the exit's address under way.
func askExitAddress(t *testing.T, x *CoreController) {
	t.Helper()
	session := x.current.Load()
	session.triggerIPResolve("test")
	time.Sleep(200 * time.Millisecond)
	session.ipFetchMu.Lock()
	defer session.ipFetchMu.Unlock()
	if !session.ipFetchBusy {
		t.Fatal("the echo ended")
	}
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
		resolveIP:    true,
		ipEchoV4:     "http://127.0.0.1:1/",
		ipEchoV6:     "http://127.0.0.1:1/",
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
	return scannedServer{"socks5://" + listener.Addr().String(), 200, reached, func() {}, 4 * time.Second}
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
	return scannedServer{link, 20, reached, server.CloseClientConnections, 10 * time.Second}
}

// cloggedGRPC stops reading the connection all its flows share once they are
// open, so nothing more leaves for it.
func cloggedGRPC(t *testing.T) scannedServer {
	t.Helper()
	const flows = 20
	reached, clogged := new(atomic.Int32), make(chan struct{})
	server := newHTTP2Server(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).Flush()
		if reached.Add(1) == flows {
			close(clogged)
		}
		_, _ = io.Copy(io.Discard, r.Body)
	})
	// Room for the uploads to fill the socket before the streams' own limits.
	server.Config.HTTP2 = &http.HTTP2Config{MaxReceiveBufferPerConnection: 64 << 20, MaxReceiveBufferPerStream: 4 << 20}
	server.Listener = cloggingListener{server.Listener, clogged}
	server.Start()
	t.Cleanup(func() { server.CloseClientConnections(); server.Close() })
	link := scannedServerUser + server.Listener.Addr().String() + "?security=none&type=grpc&serviceName=up#t"
	return scannedServer{link, flows, reached, server.CloseClientConnections, 10 * time.Second}
}

// cloggedWebSocket opens every flow's own connection and reads none.
func cloggedWebSocket(t *testing.T) scannedServer {
	t.Helper()
	reached, let := new(atomic.Int32), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		accept := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+
			base64.StdEncoding.EncodeToString(accept[:])+"\r\n\r\n")
		reached.Add(1)
		<-let
	}))
	release := sync.OnceFunc(func() { close(let) })
	t.Cleanup(func() { release(); server.Close() })
	link := scannedServerUser + server.Listener.Addr().String() + "?security=none&type=ws&path=%2Fup#t"
	return scannedServer{link, 20, reached, release, 8 * time.Second}
}

func newHTTP2Server(handler http.HandlerFunc) *httptest.Server {
	server := httptest.NewUnstartedServer(handler)
	server.Config.Protocols = new(http.Protocols)
	server.Config.Protocols.SetUnencryptedHTTP2(true)
	return server
}

type cloggingListener struct {
	net.Listener
	clogged <-chan struct{}
}

func (l cloggingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &cloggingConn{Conn: conn, clogged: l.clogged, closed: make(chan struct{})}, nil
}

type cloggingConn struct {
	net.Conn
	clogged <-chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func (c *cloggingConn) Read(b []byte) (int, error) {
	select {
	case <-c.clogged:
		<-c.closed
		return 0, net.ErrClosed
	default:
		return c.Conn.Read(b)
	}
}

func (c *cloggingConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}
