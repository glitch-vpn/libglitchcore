//go:build !no_mihomo

package core

import (
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	mihomoCfg "github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

// The bytes REJECT and a route's other servers carried are the manager's too,
// and are not what the main exit carried.
func TestMihomoTraffic_ExitIsWhatTheMainExitCarried(t *testing.T) {
	var traffic mihomoTraffic
	traffic.startSession()
	_, baseDown := statistic.DefaultManager.Total()
	statistic.DefaultManager.PushDownloaded(100)
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, down := statistic.DefaultManager.Total(); down >= baseDown+100 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("manager did not count the pushed bytes")
		}
	}
	traffic.offExitDown.Add(40)
	if rx, _ := traffic.carriedByExit(); rx != 60 {
		t.Fatalf("exit rx = %d, want 60", rx)
	}
	if rx, _ := traffic.proxied(); rx != 100 {
		t.Fatalf("proxied rx = %d, want 100: the stats the user reads count the other servers", rx)
	}
}

func TestCountMihomoOffExit_WrapsEveryLeafButTheMainExitAndGroups(t *testing.T) {
	main := adapter.NewProxy(outbound.NewDirect())
	other := adapter.NewProxy(outbound.NewRejectDrop())
	reject := adapter.NewProxy(outbound.NewReject())
	direct := adapter.NewProxy(outbound.NewDirect())
	cfg := &mihomoCfg.Config{Proxies: map[string]C.Proxy{"main": main, "other": other, "REJECT": reject, "DIRECT": direct}}
	var traffic mihomoTraffic
	countMihomoOffExit(cfg, &traffic, []string{"main"})

	if _, wrapped := main.ProxyAdapter.(*countingAdapter); wrapped {
		t.Fatal("the main exit was wrapped")
	}
	for name, proxy := range map[string]*adapter.Proxy{"other": other, "REJECT": reject} {
		counting, wrapped := proxy.ProxyAdapter.(*countingAdapter)
		if !wrapped || counting.up != &traffic.offExitUp {
			t.Fatalf("%s is not counted as off the exit", name)
		}
	}
	if counting, wrapped := direct.ProxyAdapter.(*countingAdapter); !wrapped || counting.up != &traffic.directUp {
		t.Fatal("DIRECT is not counted as direct")
	}
}
