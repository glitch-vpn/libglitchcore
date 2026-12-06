//go:build !no_xray

package core

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/xtls/xray-core/common/buf"
	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	vmessOutbound "github.com/xtls/xray-core/proxy/vmess/outbound"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

func newXrayMuxTestHandler(t *testing.T, link string, opts engineOpts) outbound.Handler {
	t.Helper()
	res, err := xrayconfig.BuildConfigResolvingAtDial(link)
	if err != nil {
		t.Fatal(err)
	}
	if err := xrayconfig.ApplyMux(res.Config, res.OutboundTags, res.VisionTags, opts.muxConcurrency, opts.xudpConcurrency); err != nil {
		t.Fatal(err)
	}
	handler, _ := buildXrayMuxFixture(t, res, nil, xrayMuxTags(res.OutboundTags, opts))
	return handler
}

func TestXrayMuxNegativeXUDPBypassesTCPPool(t *testing.T) {
	const id = "01234567-89ab-cdef-0123-456789abcdef"
	echo := addrPortOf(udpEcho(t))
	port := startLocalVMessServer(t, id, fmt.Sprintf(`"outbounds":[
		{"protocol":"freedom","settings":{"redirect":%q,"firewall":[{"action":"allow"}]}}
	]`, echo.String()))
	link := fmt.Sprintf("vmess://%s@127.0.0.1:%d", id, port)
	handler, ok := newXrayMuxTestHandler(t, link, engineOpts{muxConcurrency: 8, xudpConcurrency: -1}).(*managedMuxHandler)
	if !ok || handler.plain == nil || handler.managed || handler.settings.GetConcurrency() != 8 {
		t.Fatal("negative XUDP must add an unpooled UDP handler without replacing native TCP multiplex")
	}
	settings, err := handler.plain.ProxySettings().GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	if settings.(*vmessOutbound.Config).GetMultiplex() != nil {
		t.Fatal("UDP fallback still has multiplex enabled")
	}

	const payload = "negative XUDP"
	t.Run("UDP/443 rejected", func(t *testing.T) {
		reply, _, _, err := dispatchXrayMuxUDP(t, handler, 443, payload, true)
		if reply != "" || err == nil || !strings.Contains(err.Error(), "XUDP rejected UDP/443 traffic") {
			t.Fatalf("UDP/443 reply = %q, outbound error = %v; want policy rejection", reply, err)
		}
	})
	t.Run("other UDP bypasses TCP pool", func(t *testing.T) {
		reply, name, readErr, err := dispatchXrayMuxUDP(t, handler, echo.Port(), payload, false)
		if readErr != nil || reply != payload {
			t.Fatalf("UDP reply = %q, read error = %v, outbound error = %v; want %q", reply, readErr, err, payload)
		}
		// A native pool sets the protocol on its carrier's outbound, not this flow's.
		if name != "vmess" {
			t.Fatalf("flow outbound protocol = %q, want an unpooled VMess dispatch", name)
		}
	})
}

func dispatchXrayMuxUDP(t *testing.T, handler outbound.Handler, port uint16, payload string, closeUplink bool) (reply, protocol string, readErr, dispatchErr error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var feedback xrayMuxErrorFeedback
	target := xrayNet.UDPDestination(xrayNet.LocalHostIP, xrayNet.Port(port))
	ob := &session.Outbound{Target: target, OriginalTarget: target}
	ctx = session.ContextWithOutbounds(session.TrackedConnectionError(ctx, &feedback), []*session.Outbound{ob})
	uplink, send := pipe.New()
	receive, downlink := pipe.New()
	if err := send.WriteMultiBuffer(buf.MergeBytes(nil, []byte(payload))); err != nil {
		t.Fatal(err)
	}
	if closeUplink {
		_ = send.Close()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		handler.Dispatch(ctx, &transport.Link{Reader: uplink, Writer: downlink})
	}()
	batch, readErr := receive.ReadMultiBufferTimeout(5 * time.Second)
	defer buf.ReleaseMulti(batch)
	cancel()
	uplink.Interrupt()
	receive.Interrupt()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("dispatch did not end after cancellation")
	}
	for _, packet := range batch {
		reply += string(packet.Bytes())
	}
	return reply, ob.Name, readErr, feedback.err
}

type xrayMuxErrorFeedback struct{ err error }

func (f *xrayMuxErrorFeedback) SubmitError(err error) { f.err = err }

func TestXrayMuxRejectsUDP443WithoutNativePools(t *testing.T) {
	const link = "vless://01234567-89ab-cdef-0123-456789abcdef@127.0.0.1:1"
	for _, tt := range []struct {
		name, link string
		opts       engineOpts
	}{
		{"both pools off", link, engineOpts{muxConcurrency: -1, xudpConcurrency: -1}},
		{"vision without XUDP", link + "?security=tls&flow=xtls-rprx-vision", engineOpts{muxConcurrency: 8}},
		{"no native multiplex", "ss://aes-128-gcm:test-password@127.0.0.1:1", engineOpts{muxConcurrency: 8}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			handler, ok := newXrayMuxTestHandler(t, tt.link, tt.opts).(*managedMuxHandler)
			if !ok || handler.settings != nil {
				t.Fatal("expected a UDP/443 guard with no native pools")
			}
			var feedback xrayMuxErrorFeedback
			ctx := session.TrackedConnectionError(t.Context(), &feedback)
			ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{
				Target: xrayNet.UDPDestination(xrayNet.LocalHostIP, 443),
			}})
			handler.Dispatch(ctx, &transport.Link{})
			if feedback.err == nil || feedback.err.Error() != "XUDP rejected UDP/443 traffic" {
				t.Fatalf("UDP/443 rejection: %v", feedback.err)
			}
		})
	}
	t.Run("mux not requested", func(t *testing.T) {
		if _, ok := newXrayMuxTestHandler(t, link, engineOpts{}).(*managedMuxHandler); ok {
			t.Fatal("mux off must not add a UDP/443 guard")
		}
	})
}
