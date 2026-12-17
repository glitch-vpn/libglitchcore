//go:build with_gvisor && (!no_mihomo || (!no_xray && !with_tun2socks))

package core

import (
	"testing"
	"time"

	"github.com/metacubex/gvisor/pkg/buffer"
	"github.com/metacubex/gvisor/pkg/tcpip/link/channel"
	"github.com/metacubex/gvisor/pkg/tcpip/network/ipv6"
	"github.com/metacubex/gvisor/pkg/tcpip/stack"
)

// tunnelSYNSession is a standing tunnel on a test link. Whatever admission the
// process holds judges its SYNs.
func tunnelSYNSession(t *testing.T) synSession {
	t.Helper()
	link := channel.New(8, 1500, "")
	startTestTunnel(t, channelTun{ep: link}, 1500, &namedSession{})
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

// The tunnel judges an IPv6 SYN by what the exit is known to carry, before any
// handshake.
func TestTunnelJudgesIPv6FlowsByTheExit(t *testing.T) {
	checkStackJudgesByExit(t, func(t *testing.T, s *engineSession) synSession {
		setSingTunAdmission(s.x.admitTCPFlow)
		t.Cleanup(func() { setSingTunAdmission(nil) })
		return tunnelSYNSession(t)
	})
}

// The controller's own tunnel and its close reach the stack, with no test
// installing the admission by hand.
func TestClaimTunnel_JudgesFlowsByTheSessionUntilTheTunnelCloses(t *testing.T) {
	s := newTestSession()
	s.configureIPResolve(ipResolveConfig{enabled: true})
	t.Cleanup(s.stopIPResolve)
	if err := s.x.claimTunnel(tunnelSpec{}, &tunCopy{fd: 0}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.x.closeTunnel)
	armed := tunnelSYNSession(t)
	armed.send()
	if flags, answered := armed.answer(300 * time.Millisecond); answered {
		t.Fatalf("a session awaiting its echo answered an IPv6 SYN with flags %#x", flags)
	}
	s.exitIPv6.Store(exitIPv6Absent)
	armed.send()
	if flags, answered := armed.answer(time.Second); !answered || flags&tcpFlagRST == 0 {
		t.Fatalf("an exit without IPv6: flags %#x (answered %v), want a reset", flags, answered)
	}

	s.x.closeTunnel() // were the hook left in place, the next SYN would be reset
	stopped := tunnelSYNSession(t)
	stopped.send()
	if flags, answered := stopped.answer(time.Second); !answered || flags&tcpFlagSYN == 0 {
		t.Fatalf("after the tunnel closed: flags %#x (answered %v), want SYN+ACK", flags, answered)
	}
}
