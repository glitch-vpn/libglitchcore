//go:build !no_mihomo

package core

import (
	"context"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/metacubex/mihomo/component/resolver"
	mihomoCfg "github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	mihomoTunnel "github.com/metacubex/mihomo/tunnel"
)

var (
	// Liveness can reload mihomo while a start or stop holding coreMutex waits for
	// it, so what mihomo runs has a lock of its own.
	mihomoConfigMu sync.RWMutex
	// mihomoParseMu puts the making of configs in turn: the folder they read
	// their lists from is mihomo's, not a config's. Seconds with large lists, so
	// nobody who needs what mihomo runs waits for it. Taken before
	// mihomoConfigMu.
	mihomoParseMu sync.Mutex
)

func mihomoProxy(name string) (C.Proxy, bool) {
	mihomoConfigMu.RLock()
	defer mihomoConfigMu.RUnlock()
	proxy, ok := mihomoTunnel.Proxies()[name]
	return proxy, ok
}

const parseLockPoll = 5 * time.Millisecond

// resetConnections has every flow to a server dialed anew, through outbounds
// made anew. The flows that go direct stay.
func (r *mihomoRun) resetConnections() {
	// A stop waits for this loop, on the caller's UI thread.
	for !mihomoParseMu.TryLock() {
		if r.session.over.Load() {
			return
		}
		time.Sleep(parseLockPoll)
	}
	defer mihomoParseMu.Unlock()
	if r.session.over.Load() {
		return
	}
	cfg, err := r.parse()
	if err != nil {
		logfmt.Warnf("[mihomo] cannot rebuild server connections: %v", err)
		return
	}
	detachProxyInbound(cfg)

	mihomoConfigMu.Lock()
	defer mihomoConfigMu.Unlock()
	if r.session.over.Load() || mihomoRuns != r {
		closeMihomoOutbounds(cfg.Proxies, cfg.Providers)
		return
	}
	mihomoGate.shut()
	defer mihomoGate.open()
	outboundsClosed := closeBeside(r.config)
	r.dns.pause()
	mihomoTunnel.OnSuspend()
	r.flows.end(toServerBefore(cfg))
	<-outboundsClosed
	resetResolvers(r.resolvers)
	r.config = cfg
	// Mihomo checks the pool's members while it applies the config, and takes one
	// whose name it cannot look up for dead until the next check.
	r.dns.applying.Store(true)
	defer r.dns.applying.Store(false)
	r.dns.resume()
	r.apply(false)
}

// startAfter has a pool's first checks wait for ready.
type startAfter struct {
	P.ProxyProvider
	ready func()
}

func (s startAfter) Initial() error {
	s.ready()
	return s.ProxyProvider.Initial()
}

func (s startAfter) Close() error {
	if closer, ok := s.ProxyProvider.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

// closeBeside closes the outbounds of config while the caller ends their flows.
// Neither can go first: a stream's close waits for a server connection that
// takes nothing more until the outbound closes it, and an outbound's own client
// can wait for each flow it still has.
func closeBeside(config *mihomoCfg.Config) (closed <-chan struct{}) {
	done := make(chan struct{})
	if config == nil || len(config.Proxies)+len(config.Providers) == 0 {
		close(done)
		return done
	}
	go func() {
		defer close(done)
		closeMihomoOutbounds(config.Proxies, config.Providers)
	}()
	return done
}

// hopCloseWait is how long the outbounds that dial through a hop, all of them
// together, have to take leave of their servers before the hop closes.
const hopCloseWait = time.Second

// closeMihomoOutbounds closes the outbounds beside each other, but a hop after
// those that dial through it: their servers hear of the close by way of it.
func closeMihomoOutbounds(proxies map[string]C.Proxy, providers map[string]P.ProxyProvider) {
	for _, provider := range providers {
		if closer, ok := provider.(io.Closer); ok {
			_ = closer.Close()
		}
	}
	closed := make(map[string]chan struct{}, len(proxies))
	for name := range proxies {
		closed[name] = make(chan struct{})
	}
	through := map[string][]chan struct{}{}
	for name, proxy := range proxies {
		if hop := proxy.ProxyInfo().DialerProxy; hop != "" {
			through[hop] = append(through[hop], closed[name])
		}
	}
	late, cancel := context.WithTimeout(context.Background(), hopCloseWait)
	defer cancel()
	var closing sync.WaitGroup
	for name, proxy := range proxies {
		closing.Go(func() {
			defer close(closed[name])
			for _, exit := range through[name] {
				select {
				case <-exit:
				case <-late.Done():
				}
			}
			_ = proxy.Close()
		})
	}
	closing.Wait()
}

// resetResolvers closes the connections of each, named more than once or not.
func resetResolvers(resolvers []resolver.Resolver) {
	for i, r := range resolvers {
		if r != nil && !slices.Contains(resolvers[:i], r) {
			r.ResetConnection()
		}
	}
}
