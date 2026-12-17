//go:build !no_xray

// Package xraydialer keeps xray's system dialer on the newest session's
// instance. The dialer, the DNS client it resolves through and the outbound
// manager it hands a dialer proxy to are process globals, which every xray
// instance overwrites with its own when it is built and leaves behind when it
// closes; a session's direct outbounds resolve names through them.
package xraydialer

import (
	"context"
	"sync"

	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/instance"
	xrayCore "github.com/xtls/xray-core/core"
)

var probeSockets sync.Map

// NewSession builds a session's instance, which takes the system dialer and
// keeps it until EndSession or the next session. An instance that could not be
// built leaves the dialer to the session that has it.
func NewSession(ctx context.Context, cfg *xrayCore.Config) (*xrayCore.Instance, error) {
	return instance.NewSession(ctx, cfg)
}

// EndSession is called before the session's instance closes. The system dialer
// goes back to the session before it, when one still lives.
func EndSession(inst *xrayCore.Instance) {
	instance.EndSession(inst)
}

// NewProbe builds an instance whose outbounds resolve nothing through the
// system dialer and use no dialer proxy, as a ping's do, and gives the dialer
// back to the running session. Every socket it dials is closed by Close.
func NewProbe(cfg *xrayCore.Config) (*xrayCore.Instance, error) {
	sockets, err := bindProbeSockets(cfg)
	if err != nil {
		return nil, err
	}
	inst, err := instance.NewProbe(cfg)
	if err != nil {
		sockets.Close()
		return nil, err
	}
	probeSockets.Store(inst, sockets)
	return inst, nil
}

// ForgetGeoLists makes the instances constructed from now on read their geoip
// and geosite lists from the files, whatever earlier ones read. Instances
// already built keep the lists they have.
func ForgetGeoLists() {
	instance.ForgetGeoLists()
}
