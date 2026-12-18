// Package instance coordinates xray constructors that share the system dialer.
package instance

import (
	"context"
	"errors"
	"sync"
	_ "unsafe" // go:linkname

	dnsApp "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/common/geodata"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/transport/internet"
)

var (
	mu      sync.Mutex
	session *xrayCore.Instance
	// system is what the system dialer works through now. The last session's
	// stays in it, and a probe's when no session has been.
	system dialerSource
)

// dialerSource is an instance with the two features the system dialer takes
// from it.
type dialerSource struct {
	inst      *xrayCore.Instance
	client    dns.Client
	outbounds outbound.Manager
}

// xray builds the matchers for its private ranges the first time something
// asks, from whatever registries are set then. Built here they never read a
// registry ForgetGeoLists is replacing.
func init() {
	geodata.GetPrivateIPMatcher()
	geodata.GetPrivateDomainMatcher()
}

func NewSession(ctx context.Context, cfg *xrayCore.Config) (*xrayCore.Instance, error) {
	mu.Lock()
	defer mu.Unlock()
	if session != nil {
		return nil, errors.New("an xray session is still open")
	}
	inst, err := construct(func() (*xrayCore.Instance, error) { return xrayCore.NewWithContext(ctx, cfg) })
	if err != nil {
		restoreSystemDialer()
		return nil, err
	}
	system = dialerSourceOf(inst)
	session = inst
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
		system = dialerSourceOf(inst)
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

//go:linkname newIPRegistry github.com/xtls/xray-core/common/geodata.newIPRegistry
func newIPRegistry() *geodata.IPRegistry

//go:linkname newDomainRegistry github.com/xtls/xray-core/common/geodata.newDomainRegistry
func newDomainRegistry() *geodata.DomainRegistry

// ForgetGeoLists gives the next constructors empty registries, under the lock
// the constructors build their matchers under. The registries' own Reload first
// rebuilds every matcher still alive, an ended session's too, and fails where
// the files lack a list only that session named. With no session running, the
// system dialer also lets go of the last instance's DNS client and outbound
// manager, and the lists its outbounds hold.
func ForgetGeoLists() {
	mu.Lock()
	defer mu.Unlock()
	geodata.IPReg = newIPRegistry()
	geodata.DomainReg = newDomainRegistry()
	if session == nil {
		system = dialerSource{}
		restoreSystemDialer()
	}
}

// BuildIPMatcher builds a matcher from the current IP registry, under the lock
// ForgetGeoLists replaces it under.
func BuildIPMatcher(rules []*geodata.IPRule) (geodata.IPMatcher, error) {
	mu.Lock()
	defer mu.Unlock()
	return geodata.IPReg.BuildIPMatcher(rules)
}

func BuildDomainMatcher(rules []*geodata.DomainRule) (geodata.DomainMatcher, error) {
	mu.Lock()
	defer mu.Unlock()
	return geodata.DomainReg.BuildDomainMatcher(rules)
}

func BuildStaticHosts(hosts []*dnsApp.Config_HostMapping) (*dnsApp.StaticHosts, error) {
	mu.Lock()
	defer mu.Unlock()
	return dnsApp.NewStaticHosts(hosts)
}

func dialerSourceOf(inst *xrayCore.Instance) dialerSource {
	source := dialerSource{inst: inst}
	source.client, _ = inst.GetFeature(dns.ClientType()).(dns.Client)
	source.outbounds, _ = inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	return source
}

func restoreSystemDialer() {
	internet.InitSystemDialer(system.client, system.outbounds)
}
