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
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
)

var probeSockets sync.Map

// NewSession builds a session's instance once the previous one has closed.
func NewSession(ctx context.Context, cfg *xrayCore.Config) (*xrayCore.Instance, error) {
	return instance.NewSession(ctx, cfg)
}

// EndSession releases the slot after the session's instance closes.
func EndSession(inst *xrayCore.Instance) {
	instance.EndSession(inst)
}

// NewProbe builds an instance beside the running session's, which keeps the
// system dialer: chain tags are resolved in the instance itself, and Dial looks
// up what its outbounds would ask that dialer for. Every socket it dials is
// closed by Close.
func NewProbe(cfg *xrayCore.Config) (*xrayCore.Instance, error) {
	return NewProbeBy(cfg, nil, nil)
}

// NewProbeBy is NewProbe with the way each socket to a server is dialed, and with
// the DNS client of the instance. Nil is xray's own for either.
func NewProbeBy(cfg *xrayCore.Config, route SocketRoute, client dns.Client) (*xrayCore.Instance, error) {
	sockets, err := bindProbeSockets(cfg, route)
	if err != nil {
		return nil, err
	}
	inst, err := instance.NewProbe(cfg, client)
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
