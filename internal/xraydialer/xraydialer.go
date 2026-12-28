//go:build !no_xray

// Package xraydialer keeps xray's system dialer on the running session's
// instance. The dialer, the DNS client it resolves through and the outbound
// manager it hands a dialer proxy to are process globals, which xray's own
// constructor overwrites with the new instance's and which stay when it closes;
// a session's direct outbounds resolve names through them.
package xraydialer

import (
	"context"
	"sync"

	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/instance"
	dnsApp "github.com/xtls/xray-core/app/dns"
	xrayCore "github.com/xtls/xray-core/core"
)

var probeSockets sync.Map

// NewSession builds a session's instance once the previous one has closed.
func NewSession(ctx context.Context, cfg *xrayCore.Config) (*xrayCore.Instance, error) {
	return instance.NewSession(ctx, cfg)
}

// AddTunnelNames gives a session's instance, before it starts, its DNS client
// for the names that go into a WireGuard tunnel.
func AddTunnelNames(inst *xrayCore.Instance, cfg *dnsApp.Config) error {
	return instance.AddTunnelNames(inst, cfg)
}

// EndSession releases the slot after the session's instance closes.
func EndSession(inst *xrayCore.Instance) {
	instance.EndSession(inst)
}

// NewProbe builds an instance beside the running session's, which keeps the
// system dialer: chain tags are resolved in the instance itself, and Dial looks
// up what its outbounds would ask that dialer for. Every socket it dials is
// closed by Close, and is dialed the way route says, nil for the machine's own.
func NewProbe(cfg *xrayCore.Config, route SocketRoute) (*xrayCore.Instance, error) {
	return newProbe(cfg, route, false)
}

// NewServersOnlyProbe is NewProbe for a config whose sockets lead to its servers
// alone; ErrECHLookup refuses any other.
func NewServersOnlyProbe(cfg *xrayCore.Config, route SocketRoute) (*xrayCore.Instance, error) {
	return newProbe(cfg, route, true)
}

func newProbe(cfg *xrayCore.Config, route SocketRoute, serversOnly bool) (*xrayCore.Instance, error) {
	sockets, err := bindProbeSockets(cfg, route, serversOnly)
	if err != nil {
		return nil, err
	}
	inst, err := instance.NewProbe(cfg)
	if err != nil {
		sockets.Close()
		return nil, err
	}
	sockets.SetSession(inst)
	probeSockets.Store(inst, sockets)
	return inst, nil
}

// ForgetGeoLists makes the instances constructed from now on read their geoip
// and geosite lists from the files, whatever earlier ones read. Instances
// already built keep the lists they have.
func ForgetGeoLists() {
	instance.ForgetGeoLists()
}
