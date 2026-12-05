//go:build !no_xray

package core

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
	xrayCore "github.com/xtls/xray-core/core"
)

func (xrayEngine) ownTrafficAdapter() ownTrafficAdapter {
	return ownTrafficAdapter{
		host: pinger.XrayCandidateHost, open: openXrayOwnTrafficCandidate, probe: openXrayOwnTrafficProbe,
	}
}

func openXrayOwnTrafficProbe(route ownTrafficRoute, link string) (*pinger.Dialer, error) {
	host, err := pinger.XrayCandidateHost(owntraffic.Candidate{Engine: "xray", Link: link})
	if err != nil {
		return nil, err
	}
	_, isLiteral, litErr := owntraffic.ServerLiteralEndpoint(host)
	if litErr != nil {
		return nil, litErr
	}
	if !isLiteral {
		if route.session == nil {
			return nil, owntraffic.Unsupported
		}
		if route.policy.Kind == owntraffic.UnavailableWay {
			return nil, route.policy.Reason
		}
	}
	dialer, err := pinger.OpenXrayManagedDialer(link, func(target xrayconfig.ServerDialTarget) owntraffic.Dial {
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			return route.dialXrayServer(ctx, target, network, addr, nil)
		}
	})
	if err != nil {
		return nil, err
	}
	if route.session != nil {
		bindXrayProbeLifetime(dialer, route.session)
	}
	return dialer, nil
}

func bindXrayProbeLifetime(dialer *pinger.Dialer, session *owntraffic.Session) {
	release := sync.OnceFunc(dialer.Release)
	stop := context.AfterFunc(session.Context(), release)
	dialer.Release = func() {
		stop()
		release()
	}
}

var verifyXrayOwnTrafficPath = func(ctx context.Context, resolver owntraffic.DNS, dial owntraffic.Dial) error {
	return resolver.VerifyPath(ctx, dial)
}

func openXrayOwnTrafficCandidate(ctx context.Context, session *owntraffic.Session, p owntraffic.Policy, c owntraffic.Candidate, previous owntraffic.Path, endpoint owntraffic.Endpoint) (owntraffic.Path, error) {
	if p.DNS == nil {
		return owntraffic.Path{}, owntraffic.NoEligibleRoute
	}
	dialer, err := pinger.OpenXrayManagedDialer(c.Link, func(xrayconfig.ServerDialTarget) owntraffic.Dial {
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp" {
				return nil, owntraffic.Unsupported
			}
			checked, err := session.CurrentEndpoint(ctx, endpoint)
			if err != nil {
				return nil, err
			}
			conn, err := xraydialer.DialChecked(ctx, checked, network, addr, previous.Dial)
			if !errors.Is(err, owntraffic.Unavailable) || !xraydialer.AllowEndpointRetry(ctx) {
				return conn, err
			}
			checked, err = session.RetryEndpoint(ctx, checked)
			if err != nil {
				return nil, err
			}
			return xraydialer.DialChecked(ctx, checked, network, addr, previous.Dial)
		}
	})
	if err != nil {
		return owntraffic.Path{}, err
	}
	bindXrayProbeLifetime(dialer, session)
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if session.Context().Err() != nil {
			return nil, owntraffic.Stale
		}
		if network != "tcp" {
			return nil, owntraffic.Unsupported
		}
		if _, err := netip.ParseAddrPort(addr); err != nil {
			return nil, owntraffic.AddressRejected
		}
		return dialer.Dial(ctx, network, addr)
	}
	if err := verifyXrayOwnTrafficPath(ctx, *p.DNS, dial); err != nil {
		dialer.Release()
		if reason := owntraffic.Reason(err); reason != owntraffic.Destination {
			return owntraffic.Path{}, reason
		}
		return owntraffic.Path{}, owntraffic.Unavailable
	}
	id := sha256.Sum256(fmt.Appendf(nil, "%q|%q", previous.ID, c.Link))
	return owntraffic.Path{ID: fmt.Sprintf("xray:%x", id), Dial: dial, Release: dialer.Release}, nil
}

type xrayManagedSession struct {
	instance atomic.Pointer[xrayCore.Instance]
	release  func()
}

func bindXrayManagedSession(res *xrayconfig.BuildResult, route func() ownTrafficRoute) (*xrayManagedSession, error) {
	managed := &xrayManagedSession{}
	release, err := xraydialer.BindManagedSockets(res, func(target xrayconfig.ServerDialTarget) owntraffic.Dial {
		var order chainAddressOrder
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			r := route()
			var previous owntraffic.Dial
			if target.Via != "" {
				inst := managed.instance.Load()
				if inst == nil {
					return nil, owntraffic.Stale
				}
				previous = func(ctx context.Context, network, addr string) (net.Conn, error) {
					if network != "tcp" {
						return nil, owntraffic.Unsupported
					}
					conn, err := xraydialer.DialManagedTCP(ctx, inst, target.Via, addr)
					if err != nil {
						return nil, err
					}
					return &chainConn{Conn: conn, failed: func() { order.failed(r.session, addr) }}, nil
				}
				ctx = context.WithValue(ctx, chainAddressOrderKey{}, &order)
			}
			return r.dialXrayServer(ctx, target, network, addr, previous)
		}
	})
	if err != nil {
		return nil, err
	}
	managed.release = func() {
		managed.instance.Store(nil)
		release()
	}
	return managed, nil
}

type chainAddressOrderKey struct{}

type chainAddressOrder struct {
	mu      sync.Mutex
	session *owntraffic.Session
	address netip.Addr
}

func (o *chainAddressOrder) failed(session *owntraffic.Session, addr string) {
	endpoint, err := netip.ParseAddrPort(addr)
	if err != nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if session != nil && session.Context().Err() == nil {
		o.session, o.address = session, endpoint.Addr()
	}
}

func (o *chainAddressOrder) preferNext(session *owntraffic.Session, endpoint owntraffic.Endpoint) owntraffic.Endpoint {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.session != session {
		return endpoint
	}
	if i := slices.Index(endpoint.Addresses, o.address); i >= 0 && len(endpoint.Addresses) > 1 {
		next := (i + 1) % len(endpoint.Addresses)
		endpoint.Addresses = append(slices.Clone(endpoint.Addresses[next:]), endpoint.Addresses[:next]...)
	}
	return endpoint
}

type chainConn struct {
	net.Conn
	failed   func()
	received atomic.Bool
}

func (c *chainConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	// A lazy hop can fail on its first read; never replay application bytes.
	if !c.received.Swap(true) && n == 0 && err != nil &&
		(owntraffic.Reason(err) == owntraffic.Unavailable || owntraffic.Reason(err) == owntraffic.Destination) {
		c.failed()
	}
	return n, err
}

func (r ownTrafficRoute) dialXrayServer(ctx context.Context, target xrayconfig.ServerDialTarget, network, addr string, previous owntraffic.Dial) (net.Conn, error) {
	literalEndpoint, isLiteral, litErr := owntraffic.ServerLiteralEndpoint(target.Host)
	if litErr != nil {
		return nil, litErr
	}
	if !isLiteral {
		if r.session == nil {
			return nil, owntraffic.Unsupported
		}
		if r.policy.Kind == owntraffic.UnavailableWay {
			return nil, r.policy.Reason
		}
	}
	ctx, cancel := context.WithCancelCause(ctx)
	budget := time.AfterFunc(15*time.Second, func() { cancel(owntraffic.Unavailable) })
	retire := func() bool { return true }
	if !isLiteral && r.session != nil {
		retire = context.AfterFunc(r.session.Context(), func() { cancel(owntraffic.Stale) })
	}
	connected := false
	defer func() {
		budget.Stop()
		retire()
		if !connected {
			cancel(nil)
		}
	}()
	if !isLiteral && r.session.Context().Err() != nil {
		return nil, owntraffic.Stale
	}
	var physical owntraffic.Path
	releasePhysical := func() {}
	if previous == nil {
		if r.backend.Physical == nil {
			return nil, owntraffic.Unsupported
		}
		var err error
		physical, err = r.backend.Physical(ctx)
		if err != nil {
			if physical.Release != nil {
				physical.Release()
			}
			return nil, err
		}
		if physical.Release != nil {
			releasePhysical = physical.Release
		}
		previous = physical.Dial
		if physical.ID == "" || previous == nil {
			releasePhysical()
			return nil, owntraffic.Unsupported
		}
	}
	defer func() {
		if !connected {
			releasePhysical()
		}
	}()
	var endpoint owntraffic.Endpoint
	if isLiteral {
		endpoint = literalEndpoint
	} else {
		var releaseResolver func()
		var err error
		endpoint, releaseResolver, err = r.resolveXrayServer(ctx, target, physical)
		if releaseResolver != nil {
			defer releaseResolver()
		}
		if err != nil {
			return nil, err
		}
	}
	if order, _ := ctx.Value(chainAddressOrderKey{}).(*chainAddressOrder); order != nil {
		endpoint = order.preferNext(r.session, endpoint)
	}
	conn, err := xraydialer.DialChecked(ctx, endpoint, network, addr, previous)
	if !isLiteral && errors.Is(err, owntraffic.Unavailable) {
		endpoint, err = r.session.RetryEndpoint(ctx, endpoint)
		if err == nil {
			conn, err = xraydialer.DialChecked(ctx, endpoint, network, addr, previous)
		}
	}
	if !isLiteral && r.session.Context().Err() != nil {
		if conn != nil {
			conn.Close()
		}
		return nil, owntraffic.Stale
	}
	if err != nil {
		return nil, err
	}
	if !budget.Stop() {
		conn.Close()
		return nil, owntraffic.Unavailable
	}
	if !isLiteral && !retire() {
		conn.Close()
		return nil, owntraffic.Stale
	}
	if ctx.Err() != nil {
		conn.Close()
		return nil, owntraffic.Reason(context.Cause(ctx))
	}
	connected = true
	return &xrayDialConn{Conn: conn, release: func() {
		releasePhysical()
		cancel(nil)
	}}, nil
}

func (r ownTrafficRoute) resolveXrayServer(ctx context.Context, target xrayconfig.ServerDialTarget, physical owntraffic.Path) (owntraffic.Endpoint, func(), error) {
	scope := owntraffic.Scope{Owner: r.policy.Scope, AllowServer: true}
	if physical.ID != "" && r.backend.ActiveServer == nil && r.policy.Kind == owntraffic.Server && len(r.policy.Candidates) == 1 {
		candidate := r.policy.Candidates[0]
		if candidate.Engine == "xray" && strings.TrimSpace(candidate.Link) == strings.TrimSpace(target.Link) {
			endpoint, err := r.policy.ResolveFirstHop(ctx, r.session, physical, candidate, target.Host)
			if !errors.Is(err, owntraffic.BootstrapRefused) {
				return endpoint, nil, err
			}
		}
	}
	path, err := r.open(ctx)
	if err != nil {
		return owntraffic.Endpoint{}, nil, err
	}
	if target.Via == "" {
		for _, candidate := range r.policy.Candidates {
			if candidate.Engine == "xray" && strings.TrimSpace(candidate.Link) == strings.TrimSpace(target.Link) {
				if checked, ok := path.ServerEndpoint(candidate, target.Host); ok {
					endpoint, err := r.session.CurrentEndpoint(ctx, checked)
					return endpoint, path.Release, err
				}
			}
		}
	}
	endpoint, err := r.session.Resolve(ctx, path, scope, target.Host, owntraffic.AnyFamily)
	return endpoint, path.Release, err
}
