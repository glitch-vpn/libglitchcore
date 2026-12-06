//go:build !no_xray

// Package instance coordinates xray constructors that share the system dialer.
package instance

import (
	"context"
	"errors"
	"sync"

	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/transport/internet"
)

var (
	mu              sync.Mutex
	session         *xrayCore.Instance
	systemClient    dns.Client
	systemOutbounds outbound.Manager
)

func NewSession(ctx context.Context, cfg *xrayCore.Config) (*xrayCore.Instance, error) {
	mu.Lock()
	defer mu.Unlock()
	inst, err := construct(func() (*xrayCore.Instance, error) { return xrayCore.NewWithContext(ctx, cfg) })
	if err != nil {
		restoreSystemDialer()
		return nil, err
	}
	session = inst
	rememberSystemDialer(inst)
	return inst, nil
}

func EndSession(inst *xrayCore.Instance) {
	mu.Lock()
	defer mu.Unlock()
	if session == inst {
		session = nil
	}
}

func NewProbe(cfg *xrayCore.Config) (*xrayCore.Instance, error) {
	mu.Lock()
	defer mu.Unlock()
	inst, err := construct(func() (*xrayCore.Instance, error) { return xrayCore.New(cfg) })
	if session != nil || err != nil {
		restoreSystemDialer()
	} else {
		rememberSystemDialer(inst)
	}
	return inst, err
}

func construct(newInstance func() (*xrayCore.Instance, error)) (inst *xrayCore.Instance, err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("xray failed while constructing the config")
		}
	}()
	return newInstance()
}

func Release() {
	mu.Lock()
	defer mu.Unlock()
	if session == nil {
		systemClient, systemOutbounds = nil, nil
		restoreSystemDialer()
	}
}

func rememberSystemDialer(inst *xrayCore.Instance) {
	systemClient, _ = inst.GetFeature(dns.ClientType()).(dns.Client)
	systemOutbounds, _ = inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
}

func restoreSystemDialer() {
	internet.InitSystemDialer(systemClient, systemOutbounds)
}
