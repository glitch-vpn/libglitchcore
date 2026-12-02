//go:build !no_xray

package core

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

// socksConnect opens a flow through a SOCKS5 proxy to an IPv4 address.
func socksConnect(proxy string, target net.IP, port int) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", proxy, 5*time.Second)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	reply := make([]byte, 10)
	_, _ = conn.Write([]byte{5, 1, 0})
	if _, err := io.ReadFull(conn, reply[:2]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	ip4 := target.To4()
	_, _ = conn.Write([]byte{5, 1, 0, 1, ip4[0], ip4[1], ip4[2], ip4[3], byte(port >> 8), byte(port)})
	if _, err := io.ReadFull(conn, reply); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// A flow the exit carries is answered every few seconds while the user also
// talks, once a second, to a host a rule sends direct and to one a rule blocks.
// What goes elsewhere is not the exit's to answer, so it neither asks for probes
// nor resets the wait between them: the exit is probed when it starts and then
// no more often than the idle interval.
func TestXrayLiveness_FlowsBesideTheExitDoNotKeepItProbed(t *testing.T) {
	const (
		window       = 24 * time.Second
		idleInterval = 12 * time.Second
		direct       = "127.0.0.2"
		blocked      = "127.0.0.3"
		crlf         = "\r\n"
	)
	probeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer probeServer.Close()

	directHost, err := net.Listen("tcp", direct+":0")
	if err != nil {
		t.Skipf("no loopback address of its own: %v", err)
	}
	defer directHost.Close()
	go func() {
		for {
			conn, err := directHost.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, conn); _ = conn.Close() }()
		}
	}()

	exit := &answeringExit{trickleEvery: 3 * time.Second, relayedPort: probeServer.Listener.Addr().(*net.TCPAddr).Port}
	opts := map[string]string{
		"probeUrl":     probeServer.URL + "/generate_204",
		"routingTiers": `[{"direct":["` + direct + `"]},{"block":["` + blocked + `"]}]`,
	}
	for key, value := range fastLivenessOpts {
		opts[key] = value
	}
	opts["livenessIntervalSec"] = strconv.Itoa(int(idleInterval / time.Second))
	x, proxy := startXrayOnExit(t, exit.start(t), opts)
	if !waitSocksReady(proxy) {
		t.Fatal("the proxy inbound does not accept")
	}

	exitFlow, err := socksConnect(proxy, net.ParseIP("203.0.113.7"), 80)
	if err != nil {
		t.Fatal(err)
	}
	defer exitFlow.Close()
	go func() { _, _ = io.Copy(io.Discard, exitFlow) }()

	_, txBefore, _ := x.xrayLivenessTraffic()
	for end := time.Now().Add(window); time.Now().Before(end); time.Sleep(time.Second) {
		for _, host := range []struct {
			address string
			port    int
		}{{direct, directHost.Addr().(*net.TCPAddr).Port}, {blocked, 80}} {
			// A flow a rule blocks may be refused: what the user did is what counts.
			if side, err := socksConnect(proxy, net.ParseIP(host.address), host.port); err == nil {
				_, _ = side.Write([]byte("GET / HTTP/1.1" + crlf + "Host: other" + crlf + crlf))
				_ = side.Close()
			}
		}
	}
	_, txAfter, _ := x.xrayLivenessTraffic()

	if txAfter != txBefore {
		t.Errorf("flows that go direct or are blocked moved the exit's sent bytes by %d", txAfter-txBefore)
	}
	if got, most := exit.relayed.Load(), int64(window/idleInterval)+1; got > most {
		t.Errorf("%d probes in %v, want at most %d: one on start and one an idle interval", got, window, most)
	}
}
