//go:build service && windows

package core

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/netip"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/linkrelay"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/metacubex/sing/common/control"
	"github.com/miekg/dns"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// A test replaces it and must not reach the network.
var outsideTunnel = fetchPassNetwork{lookup: lookupPhysical, connector: physicalConnector}

func physicalConnector(record uint16) (func(context.Context, netip.AddrPort) (net.Conn, error), error) {
	network, family := "tcp4", winipcfg.AddressFamily(windows.AF_INET)
	if record == dns.TypeAAAA {
		network, family = "tcp6", windows.AF_INET6
	}
	physical, err := physicalDefaultFor(family)
	if err != nil {
		return nil, err
	}
	return connectorOver(physical, network), nil
}

// connectorOver dials nothing when the socket cannot be bound to adapter.
func connectorOver(adapter physicalAdapter, network string) func(context.Context, netip.AddrPort) (net.Conn, error) {
	dialer := &net.Dialer{Control: bindFetchPass(int(adapter.index))}
	return func(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
		return dialer.DialContext(ctx, network, address.String())
	}
}

// A test wraps it to read the socket it bound.
var bindFetchPass = func(index int) control.Func {
	return control.BindToInterface(nil, "", index)
}

// admitFetchPass checks and registers a pass; serve does the rest, once no lock
// is held.
func admitFetchPass(ctl *CoreController, payload json.RawMessage) pipeResponse {
	target, err := readFetchPassTarget(payload)
	if err != nil {
		return pipeResponse{OK: false, Error: string(owntraffic.InvalidPolicy)}
	}
	trafficBlockMu.Lock()
	defer trafficBlockMu.Unlock()
	ctx, end := context.WithTimeout(context.Background(), fetchPassLimit)
	pass := &fetchPass{fetchPassTarget: target, ctx: ctx, end: end}
	// Registered before the check: what comes in during it ends the pass.
	if !currentFetchPass.CompareAndSwap(nil, pass) || !mayFetchPastBlockLocked(ctl) {
		pass.release()
		return pipeResponse{OK: false, Error: string(owntraffic.NoEligibleRoute)}
	}
	log.Printf("[traffic] one direct connection is let past the block")
	return pipeResponse{OK: true, pass: pass}
}

// mayFetchPastBlockLocked: the block is on and kept, and no session could carry
// the download. A start counts before it ends the pass there is, so one that
// comes in meanwhile is either seen here or ends the pass this admits. The
// caller holds trafficBlockMu.
func mayFetchPastBlockLocked(ctl *CoreController) bool {
	if !heldOn() || trafficBlock.record.Awaiting || ctl.starts.any(func(engineStart) bool { return true }) {
		return false
	}
	session := ctl.current.Load()
	if session == nil {
		return true
	}
	up, _, known := session.livenessSnapshot()
	return known && !up
}

// serve carries the pass over its command pipe until either end closes, the
// pass is ended or service does.
func (p *fetchPass) serve(service context.Context, client net.Conn, answer func(pipeResponse)) {
	defer p.release()
	defer context.AfterFunc(service, p.end)()
	linkrelay.Carry(p.ctx, client, func(ctx context.Context) (net.Conn, error) {
		outside := outsideTunnel
		if p.Servers != nil {
			outside.second = func(ctx context.Context, host string) (net.IP, error) {
				return askSecondResolver(ctx, host, dnsconfig.Config{Servers: p.Servers})
			}
		}
		return outside.dial(ctx, p.Host, p.Port)
	}, func(err error) {
		if err != nil {
			answer(pipeResponse{OK: false, Error: string(owntraffic.Reason(err))})
			return
		}
		answer(pipeResponse{OK: true})
	})
}

func (p *fetchPass) release() {
	p.end()
	currentFetchPass.CompareAndSwap(p, nil)
}

const powerEventSuspend = 4 // PBT_APMSUSPEND

func onPowerEvent(eventType uint32) {
	if eventType == powerEventSuspend {
		endFetchPass()
	}
}
