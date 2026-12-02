//go:build !no_xray

package core

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"

	"github.com/glitch-vpn/libglitchcore/internal/liveness"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
)

// routingDispatcher is a dispatcher whose flows end at a tag a test names, and
// that echoes what it is sent.
type routingDispatcher struct {
	tag string
}

func (routingDispatcher) Type() interface{} { return nil }
func (routingDispatcher) Start() error      { return nil }
func (routingDispatcher) Close() error      { return nil }

func (d routingDispatcher) Dispatch(ctx context.Context, _ xrayNet.Destination) (*transport.Link, error) {
	outbounds := session.OutboundsFromContext(ctx)
	outbounds[len(outbounds)-1].Tag = d.tag
	fromExit, toUser := pipe.New(pipe.WithoutSizeLimit())
	answer := buf.New()
	_, _ = answer.WriteString("answer")
	_ = toUser.WriteMultiBuffer(buf.MultiBuffer{answer})
	return &transport.Link{Reader: fromExit, Writer: discardWriter{}}, nil
}

func (d routingDispatcher) DispatchLink(ctx context.Context, _ xrayNet.Destination, link *transport.Link) error {
	outbounds := session.OutboundsFromContext(ctx)
	outbounds[len(outbounds)-1].Tag = d.tag
	mb, err := link.Reader.ReadMultiBuffer()
	buf.ReleaseMulti(mb)
	if err != nil {
		return err
	}
	answer := buf.New()
	_, _ = answer.WriteString("answer")
	return link.Writer.WriteMultiBuffer(buf.MultiBuffer{answer})
}

type discardWriter struct{}

func (discardWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	return nil
}

func userFlowContext(tag string) context.Context {
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: tag})
	return session.ContextWithOutbounds(ctx, []*session.Outbound{{}})
}

func readAll(t *testing.T, r buf.Reader) {
	t.Helper()
	mb, err := r.ReadMultiBuffer()
	if err != nil {
		t.Fatal(err)
	}
	buf.ReleaseMulti(mb)
}

// Only bytes that came back through an outbound of the main exit are proof that
// it carries; what a flow sends is counted whichever way it is routed.
func TestXrayCountingDispatcher_CountsWhatTheMainExitSentBack(t *testing.T) {
	destination := xrayNet.TCPDestination(xrayNet.ParseAddress("203.0.113.5"), 443)
	cases := []struct {
		name         string
		inbound, tag string
		wantRx       uint64
		wantTx       uint64
	}{
		{"main exit", "app", "proxy", 6, 5},
		{"another named server", "app", "server-b", 0, 5},
		{"direct", "app", "direct", 0, 5},
		{"the core's own probe", xrayconfig.ExitEchoTag, "proxy", 0, 0},
	}
	for _, c := range cases {
		t.Run(c.name+"/Dispatch", func(t *testing.T) {
			traffic := newXrayUserTraffic([]string{"proxy"})
			d := &xrayCountingDispatcher{Dispatcher: routingDispatcher{tag: c.tag}, traffic: traffic}
			link, err := d.Dispatch(userFlowContext(c.inbound), destination)
			if err != nil {
				t.Fatal(err)
			}
			sent := buf.New()
			_, _ = sent.WriteString("hello")
			_ = link.Writer.WriteMultiBuffer(buf.MultiBuffer{sent})
			readAll(t, link.Reader)
			if rx, tx := traffic.read(); rx != c.wantRx || tx != c.wantTx {
				t.Fatalf("rx, tx = %d, %d, want %d, %d", rx, tx, c.wantRx, c.wantTx)
			}
		})
		t.Run(c.name+"/DispatchLink", func(t *testing.T) {
			traffic := newXrayUserTraffic([]string{"proxy"})
			d := &xrayCountingDispatcher{Dispatcher: routingDispatcher{tag: c.tag}, traffic: traffic}
			fromUser, toDispatcher := pipe.New(pipe.WithoutSizeLimit())
			fromDispatcher, toUser := pipe.New(pipe.WithoutSizeLimit())
			sent := buf.New()
			_, _ = sent.WriteString("hello")
			_ = toDispatcher.WriteMultiBuffer(buf.MultiBuffer{sent})
			if err := d.DispatchLink(userFlowContext(c.inbound), destination, &transport.Link{Reader: fromUser, Writer: toUser}); err != nil {
				t.Fatal(err)
			}
			readAll(t, fromDispatcher)
			if rx, tx := traffic.read(); rx != c.wantRx || tx != c.wantTx {
				t.Fatalf("rx, tx = %d, %d, want %d, %d", rx, tx, c.wantRx, c.wantTx)
			}
		})
	}
}

// answeringExit is a SOCKS5 server on loopback standing for an exit. It answers
// every CONNECT with success and, in blackhole mode, relays nothing, or relays
// to the destination and refuses when that fails.
type answeringExit struct {
	blackhole bool
}

func (e answeringExit) start(t *testing.T) int {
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
			go e.serve(client)
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

func (e answeringExit) serve(client net.Conn) {
	defer client.Close()
	head := make([]byte, 262)
	if _, err := io.ReadFull(client, head[:2]); err != nil {
		return
	}
	_, _ = io.ReadFull(client, head[:head[1]])
	_, _ = client.Write([]byte{5, 0})
	if _, err := io.ReadFull(client, head[:4]); err != nil {
		return
	}
	var host string
	switch head[3] {
	case 1:
		_, _ = io.ReadFull(client, head[:4])
		host = net.IP(head[:4]).String()
	case 3:
		_, _ = io.ReadFull(client, head[:1])
		length := int(head[0])
		_, _ = io.ReadFull(client, head[:length])
		host = string(head[:length])
	default:
		return
	}
	_, _ = io.ReadFull(client, head[:2])
	port := binary.BigEndian.Uint16(head[:2])
	if e.blackhole {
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
}

func startXrayOnExit(t *testing.T, exitPort int, opts map[string]string) (*CoreController, string) {
	t.Helper()
	x := newXraySessionController(t)
	request, addr := xrayProxyStart(t)
	request.Config = "socks://127.0.0.1:" + strconv.Itoa(exitPort) + "#exit"
	delete(request.Opts, "livenessSec")
	for key, value := range opts {
		request.Opts[key] = value
	}
	if result := x.HandleXrayStart(request); result != glitchCoreResultSuccess {
		t.Fatalf("xray start = %d", result)
	}
	return x, addr
}

func closedLoopbackPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	return port
}

var fastLivenessOpts = map[string]string{
	"livenessIntervalSec": "10", "livenessProbeTimeoutSec": "2", "livenessQuickIntervalSec": "1",
	"livenessSilenceSec": "1", "livenessStallSec": "1",
}

// A SOCKS exit answers every CONNECT, so xray's own bytes with the server come
// back for a probe that reaches nothing. Those are not the link carrying data:
// the link reads down.
func TestXrayLiveness_AnExitThatAnswersButReachesNothingReadsDown(t *testing.T) {
	for name, exit := range map[string]struct {
		answeringExit
		probeURL string
	}{
		"upstream refuses":     {answeringExit{}, "http://127.0.0.1:" + strconv.Itoa(closedLoopbackPort(t)) + "/generate_204"},
		"upstream black holed": {answeringExit{blackhole: true}, "http://203.0.113.1/generate_204"},
	} {
		t.Run(name, func(t *testing.T) {
			opts := map[string]string{"probeUrl": exit.probeURL}
			for key, value := range fastLivenessOpts {
				opts[key] = value
			}
			x, _ := startXrayOnExit(t, exit.start(t), opts)
			deadline := time.Now().Add(30 * time.Second)
			for !linkIs(x, liveness.StateDown) {
				if time.Now().After(deadline) {
					t.Fatalf("link still %v after 30 s of probes that reach nothing", liveness.State(x.linkState.Load()))
				}
				time.Sleep(100 * time.Millisecond)
			}
		})
	}
}

// The probe's connection to the exit, closed as TLS closes it, moves xray's
// own outbound counters, and none of the user's.
func TestXrayLiveness_ProbeTrafficIsNeitherProofNorSilence(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()
	exitPort := answeringExit{}.start(t)
	x, proxyAddr := startXrayOnExit(t, exitPort, map[string]string{"livenessIntervalSec": "300"})
	address := server.Listener.Addr().String()

	probe := func() {
		dial := x.xrayTunnelDial(x.xrayCoreInstance, xrayconfig.ExitEchoTag, x.sessionGen.Load())
		conn, err := dial(context.Background(), "tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Transport: &http.Transport{
			DialContext:       func(context.Context, string, string) (net.Conn, error) { return conn, nil },
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
		}}
		response, err := client.Get("https://" + address)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		client.CloseIdleConnections()
		_ = conn.Close()
	}
	// The exit is probed on start; let that settle.
	time.Sleep(time.Second)
	rxBefore, txBefore, _ := x.xrayLivenessTraffic()
	outboundRxBefore, outboundTxBefore := x.getXrayTraffic()
	for range 3 {
		probe()
	}
	time.Sleep(time.Second)
	rx, tx, ok := x.xrayLivenessTraffic()
	outboundRx, outboundTx := x.getXrayTraffic()
	if !ok {
		t.Fatal("no liveness traffic while the session runs")
	}
	if outboundRx == outboundRxBefore || outboundTx == outboundTxBefore {
		t.Fatalf("the probes moved xray's outbound counters by %d down, %d up: the test would not tell", outboundRx-outboundRxBefore, outboundTx-outboundTxBefore)
	}
	if rx != rxBefore || tx != txBefore {
		t.Fatalf("three probes moved the user's traffic by %d down, %d up", rx-rxBefore, tx-txBefore)
	}

	// The user's own flow through the proxy inbound does.
	transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: proxyAddr}), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}
	response, err := (&http.Client{Transport: transport}).Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	time.Sleep(200 * time.Millisecond)
	if userRx, userTx, _ := x.xrayLivenessTraffic(); userRx <= rx || userTx <= tx {
		t.Fatalf("a user's request through the exit moved the user's traffic to %d down, %d up from %d, %d", userRx, userTx, rx, tx)
	}
}
