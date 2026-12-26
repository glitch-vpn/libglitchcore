// Package instance coordinates xray constructors that share the system dialer.
package instance

import (
	"context"
	"errors"
	"reflect"
	"sync"
	_ "unsafe" // go:linkname

	dnsApp "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/common/geodata"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/dns/localdns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/transport/internet"
)

var (
	mu      sync.Mutex
	session *xrayCore.Instance
	// system is what the system dialer works through now. The last session's
	// stays in it.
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

// NewProbe builds an instance next to the running session's. The system dialer
// reads its DNS client under no lock, so the constructor that sets it cannot be
// used here even to set it back: a site the session dials directly would
// meanwhile be asked of the probe's resolver.
func NewProbe(cfg *xrayCore.Config) (*xrayCore.Instance, error) {
	mu.Lock()
	defer mu.Unlock()
	return construct(func() (*xrayCore.Instance, error) { return newBesideSystemDialer(cfg) })
}

// newBesideSystemDialer is xray's own constructor without what that one sets for
// the whole process: the system dialer and what xray reads from the environment.
// TestAProbesInstanceIsXraysOwn fails when the two come apart.
func newBesideSystemDialer(cfg *xrayCore.Config) (*xrayCore.Instance, error) {
	inst := &xrayCore.Instance{}
	field := reflect.ValueOf(inst).Elem().FieldByName("ctx")
	*(*context.Context)(field.Addr().UnsafePointer()) = context.Background()
	for _, app := range cfg.App {
		settings, err := app.GetInstance()
		if err != nil {
			return nil, err
		}
		built, err := xrayCore.CreateObject(inst, settings)
		if err != nil {
			return nil, err
		}
		if feature, ok := built.(features.Feature); ok {
			if err := inst.AddFeature(feature); err != nil {
				return nil, err
			}
		}
	}
	for _, fallback := range []features.Feature{localdns.New(), policy.DefaultManager{}, routing.DefaultRouter{}, stats.NoopManager{}} {
		if inst.GetFeature(fallback.Type()) != nil {
			continue
		}
		if err := inst.AddFeature(fallback); err != nil {
			return nil, err
		}
	}
	if reflect.ValueOf(inst).Elem().FieldByName("pendingResolutions").Len() > 0 {
		return nil, errors.New("not every dependency of the config is there")
	}
	for _, in := range cfg.Inbound {
		if err := xrayCore.AddInboundHandler(inst, in); err != nil {
			return nil, err
		}
	}
	for _, ob := range cfg.Outbound {
		if err := xrayCore.AddOutboundHandler(inst, ob); err != nil {
			return nil, err
		}
	}
	return inst, nil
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

// tunnelNames is an instance's DNS client for the names its WireGuard outbounds
// have this side look up, beside the one xray's own parts ask.
type tunnelNames struct{ dns.Client }

func (tunnelNames) Type() any { return (*tunnelNames)(nil) }

// AddTunnelNames gives inst, before it starts, a client for the names that go
// into a tunnel.
func AddTunnelNames(inst *xrayCore.Instance, cfg *dnsApp.Config) error {
	mu.Lock()
	defer mu.Unlock()
	client, err := xrayCore.CreateObject(inst, cfg)
	if err != nil {
		return err
	}
	return inst.AddFeature(tunnelNames{client.(dns.Client)})
}

// HasTunnelNames reports whether AddTunnelNames gave inst a client.
func HasTunnelNames(inst *xrayCore.Instance) bool {
	return inst.GetFeature((*tunnelNames)(nil)) != nil
}

// TunnelNames is the client AddTunnelNames gave inst, or else its only one.
func TunnelNames(inst *xrayCore.Instance) dns.Client {
	if names, ok := inst.GetFeature((*tunnelNames)(nil)).(tunnelNames); ok {
		return names.Client
	}
	return inst.GetFeature(dns.ClientType()).(dns.Client)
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
