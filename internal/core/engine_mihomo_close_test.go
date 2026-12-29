//go:build !no_mihomo

package core

import (
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

type closingProxy struct {
	C.Proxy
	hop   string
	close func()
}

func (p closingProxy) ProxyInfo() C.ProxyInfo { return C.ProxyInfo{DialerProxy: p.hop} }
func (p closingProxy) Close() error           { p.close(); return nil }

func TestMihomoOutbounds_AHopClosesAfterWhatDialsThroughIt(t *testing.T) {
	order := make(chan string, 3)
	proxy := func(name, hop string) C.Proxy {
		return closingProxy{hop: hop, close: func() {
			if hop != "" {
				time.Sleep(20 * time.Millisecond)
			}
			order <- name
		}}
	}
	closeMihomoOutbounds(map[string]C.Proxy{
		"first": proxy("first", ""), "second": proxy("second", "first"), "exit": proxy("exit", "second"),
	}, nil)
	for _, want := range []string{"exit", "second", "first"} {
		if got := <-order; got != want {
			t.Errorf("%s closed where %s was due", got, want)
		}
	}
}

func TestMihomoOutbounds_StalledOnesHoldTheHopForOneWaitInAll(t *testing.T) {
	release := make(chan struct{})
	proxies := map[string]C.Proxy{}
	hopClosed, otherClosed := make(chan time.Duration, 1), make(chan time.Duration, 1)
	began := time.Now()
	for _, exit := range []string{"a", "b", "c"} {
		proxies[exit] = closingProxy{hop: "hop", close: func() { <-release }}
	}
	proxies["hop"] = closingProxy{close: func() { hopClosed <- time.Since(began) }}
	proxies["other"] = closingProxy{close: func() { otherClosed <- time.Since(began) }}
	done := make(chan struct{})
	go func() {
		defer close(done)
		closeMihomoOutbounds(proxies, nil)
	}()
	if took := <-otherClosed; took > hopCloseWait/2 {
		t.Errorf("an outbound of no hop closed after %v", took)
	}
	if took := <-hopClosed; took < hopCloseWait || took > hopCloseWait*3/2 {
		t.Errorf("the hop closed after %v, want one wait of %v", took, hopCloseWait)
	}
	close(release)
	<-done
}
