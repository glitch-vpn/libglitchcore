//go:build !no_xray

package core

import (
	"context"
	"net/netip"
	"slices"
	"sync"

	"github.com/xtls/xray-core/app/dns/fakedns"
	"github.com/xtls/xray-core/common"
	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// xrayFakePools holds the process's pools by their range.
var xrayFakePools = struct {
	mu      sync.RWMutex
	byRange map[string]*fakedns.Holder
}{byRange: map[string]*fakedns.Holder{}}

func init() {
	fakeAddressBooks = append(fakeAddressBooks, xrayFakeAddressName)
	common.Must(common.RegisterConfig((*wrapperspb.BytesValue)(nil), func(_ context.Context, config interface{}) (interface{}, error) {
		var session fakedns.FakeDnsPoolMulti
		if err := proto.Unmarshal(config.(*wrapperspb.BytesValue).GetValue(), &session); err != nil {
			return nil, err
		}
		answering, err := xrayFakePoolsFor(session.GetPools())
		if err != nil {
			return nil, err
		}
		return &xrayFakeAddresses{answering: answering}, nil
	}))
}

// keepFakeAddresses has the instance answer from the process's pools, in place
// of pools of its own, and know every address given out before it. A session
// with fake-ip off answers from none and still knows them.
func keepFakeAddresses(cfg *xrayCore.Config) {
	session := wrapperspb.Bytes(nil)
	cfg.App = slices.DeleteFunc(cfg.App, func(app *serial.TypedMessage) bool {
		if app.Type != serial.GetMessageType(&fakedns.FakeDnsPoolMulti{}) {
			return false
		}
		session.Value = app.Value
		return true
	})
	cfg.App = slices.Insert(cfg.App, 0, serial.ToTypedMessage(session))
}

func xrayFakePoolsFor(session []*fakedns.FakeDnsPool) ([]*fakedns.Holder, error) {
	xrayFakePools.mu.Lock()
	defer xrayFakePools.mu.Unlock()
	var pools []*fakedns.Holder
	for _, config := range session {
		pool, ok := xrayFakePools.byRange[config.GetIpPool()]
		if !ok {
			var err error
			if pool, err = fakedns.NewFakeDNSHolderConfigOnly(config); err != nil {
				return nil, err
			}
			if err := pool.Start(); err != nil {
				return nil, err
			}
			xrayFakePools.byRange[config.GetIpPool()] = pool
		}
		pools = append(pools, pool)
	}
	return pools, nil
}

func xrayFakeAddressName(addr netip.Addr) (string, bool) {
	address := xrayNet.IPAddress(addr.AsSlice())
	if address == nil {
		return "", false
	}
	xrayFakePools.mu.RLock()
	defer xrayFakePools.mu.RUnlock()
	for _, pool := range xrayFakePools.byRange {
		if name := pool.GetDomainFromFakeDNS(address); name != "" {
			return name, true
		}
	}
	return "", false
}

// xrayFakeAddresses is one instance's fake DNS. It answers from the pools its
// config names and finds the name of an address either engine gave out.
type xrayFakeAddresses struct{ answering []*fakedns.Holder }

var _ dns.FakeDNSEngineRev0 = (*xrayFakeAddresses)(nil)

func (*xrayFakeAddresses) Type() interface{} { return (*dns.FakeDNSEngine)(nil) }

// Start leaves the pools alone: a pool's own Start empties it.
func (*xrayFakeAddresses) Start() error { return nil }

func (*xrayFakeAddresses) Close() error { return nil }

func (f *xrayFakeAddresses) GetFakeIPForDomain(domain string) []xrayNet.Address {
	return f.GetFakeIPForDomain3(domain, true, true)
}

func (f *xrayFakeAddresses) GetFakeIPForDomain3(domain string, ipv4, ipv6 bool) []xrayNet.Address {
	var addresses []xrayNet.Address
	for _, pool := range f.answering {
		addresses = append(addresses, pool.GetFakeIPForDomain3(domain, ipv4, ipv6)...)
	}
	return addresses
}

func (*xrayFakeAddresses) GetDomainFromFakeDNS(address xrayNet.Address) string {
	if !address.Family().IsIP() {
		return ""
	}
	addr, _ := netip.AddrFromSlice(address.IP())
	name, _ := fakeAddressName(addr)
	return name
}

func (f *xrayFakeAddresses) IsIPInIPPool(address xrayNet.Address) bool {
	return slices.ContainsFunc(f.answering, func(pool *fakedns.Holder) bool { return pool.IsIPInIPPool(address) }) ||
		f.GetDomainFromFakeDNS(address) != ""
}
