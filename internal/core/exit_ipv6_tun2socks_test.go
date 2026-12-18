//go:build !no_xray && with_tun2socks

package core

import (
	"net/netip"
	"testing"
	"time"
	_ "unsafe"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/adapter"
	"github.com/xjasonlyu/tun2socks/v2/engine"
)

type neverHandler struct{}

func (neverHandler) HandleTCP(adapter.TCPConn) {}
func (neverHandler) HandleUDP(adapter.UDPConn) {}

// The bridge's TUN stack, which xray and mihomo on Windows run, judges an IPv6
// SYN by what the exit is known to carry, before any handshake.
func TestBridgeStackJudgesIPv6FlowsByTheExit(t *testing.T) {
	checkStackJudgesByExit(t, bridgeStackSession)
}

func bridgeStackSession(t *testing.T, session *engineSession) synSession {
	t.Helper()
	link := channel.New(8, 1500, "")
	s, err := core.CreateStack(&core.Config{LinkEndpoint: link, TransportHandler: neverHandler{}, TCPAdmission: bridgeAdmission(session.x.admitTCPFlow)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { core.CloseStack(s) })
	return synSession{
		send: func() {
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(synPacket(testDestination))})
			defer pkt.DecRef()
			link.InjectInbound(ipv6.ProtocolNumber, pkt)
		},
		answer: func(wait time.Duration) (byte, bool) {
			deadline := time.Now().Add(wait)
			for time.Now().Before(deadline) {
				if reply := link.Read(); reply != nil {
					defer reply.DecRef()
					return replyFlags(t, reply.ToView().AsSlice()), true
				}
				time.Sleep(10 * time.Millisecond)
			}
			return 0, false
		},
	}
}

func TestBridgeStackResetsDirectIPv6WithoutPhysicalIPv6(t *testing.T) {
	prev := localCarriesIPv6
	localCarriesIPv6 = func(netip.Addr, string) bool { return false }
	t.Cleanup(func() { localCarriesIPv6 = prev })
	current := newTestSession()
	current.configureIPResolve(ipResolveConfig{hasRouting: true, routing: routing.Profile{Mode: routing.ModeDirectAll}})
	t.Cleanup(current.stopIPResolve)
	session := bridgeStackSession(t, current)
	session.send()
	if flags, answered := session.answer(time.Second); !answered || flags&tcpFlagRST == 0 || flags&tcpFlagSYN != 0 {
		t.Fatalf("got flags %#x and answered %t, want only a reset", flags, answered)
	}
}

// engineTCPAdmission is the admission the next engine start builds its stack
// with.
//
//go:linkname engineTCPAdmission github.com/xjasonlyu/tun2socks/v2/engine._tcpAdmission
var engineTCPAdmission core.TCPAdmission

// The engine clears its admission on every stop and on a failed start, so each
// session's bridge sets it again, and what it sets is the session's judgement.
func TestPrepareBridgeEngine_SetsTheSessionsTCPAdmissionEachTime(t *testing.T) {
	for session := 1; session <= 2; session++ {
		current := newTestSession()
		current.exitIPv6.Store(exitIPv6Absent)
		prepareBridgeEngine(&engine.Key{}, current.x.admitTCPFlow)
		if engineTCPAdmission == nil {
			t.Fatalf("session %d: no TCP admission set", session)
		}
		if got := engineTCPAdmission(netip.AddrPortFrom(testDestination, 443)); got != core.TCPReset {
			t.Fatalf("session %d: verdict for IPv6 through an exit without it = %d, want reset", session, got)
		}
		if err := engine.Stop(); err != nil {
			t.Fatal(err)
		}
		if engineTCPAdmission != nil {
			t.Fatalf("session %d: the engine kept its TCP admission after a stop", session)
		}
	}
}
