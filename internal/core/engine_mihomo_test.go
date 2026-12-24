//go:build !no_mihomo

package core

import (
	"context"
	"strings"
	"testing"
	"time"

	mihomoCfg "github.com/metacubex/mihomo/config"
	mihomoLog "github.com/metacubex/mihomo/log"

	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

func TestEngineRegistry_HasMihomo(t *testing.T) {
	e, ok := engineRegistry["mihomo"]
	if !ok {
		t.Fatal(`engine "mihomo" not registered`)
	}
	if e.ID() != "mihomo" {
		t.Errorf(`engine "mihomo" reports ID() = %q`, e.ID())
	}
}

// mihomo's events reach the sink at mihomo's own level, through its
// subscription; the printer is silent from the package's init.
func TestMihomoLogBridge_KeepsMihomosLevel(t *testing.T) {
	logs := captureLogs(t, 2)
	startMihomoLogBridge()
	t.Cleanup(stopMihomoLogBridge)

	mihomoLog.Debugln("[DNS] resolve %s", "example.com")
	mihomoLog.Infoln("[TCP] dial failed")
	mihomoLog.Warnln("[Provider] error in health check")
	mihomoLog.Errorln("[Config] started")

	want := []capturedLog{
		{LogEvent, "debug", "mihomo", "[DNS] resolve example.com"},
		{LogEvent, "info", "mihomo", "[TCP] dial failed"},
		{LogEvent, "warn", "mihomo", "[Provider] error in health check"},
		{LogError, "error", "mihomo", "[Config] started"},
	}
	// mihomo's goroutines and finalizers from earlier tests log too, at any
	// moment, so only the lines carrying this test's four messages are
	// compared, at whatever level they arrived.
	ownLines := func() []capturedLog {
		var own []capturedLog
		for _, entry := range logs() {
			for _, line := range want {
				if entry.Message == line.Message {
					own = append(own, entry)
				}
			}
		}
		return own
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(ownLines()) < len(want) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := ownLines(); len(got) != len(want) || !equalLogSets(got, want) {
		t.Errorf("mihomo lines at the sink = %+v, want %+v; every mihomo line captured: %+v", got, want, logs())
	}
}

func equalLogSets(got, want []capturedLog) bool {
	for _, line := range want {
		found := false
		for _, entry := range got {
			if entry == line {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// The core writes mihomo's printer level once, in init, and the package's
// tests do not run in parallel, so nothing else is writing it here.
func TestMihomoPrinter_IsSilentFromInit(t *testing.T) {
	if mihomoLog.Level() != mihomoLog.SILENT {
		t.Errorf("mihomo's own printer is at %v, want silent", mihomoLog.Level())
	}
}

// ApplyConfig sets mihomo's printer from the config it is given.
func TestMihomoTeardownConfig_IsSilent(t *testing.T) {
	cfg, err := mihomoCfg.Parse([]byte(mihomoTeardownConfig))
	if err != nil {
		t.Fatalf("teardown config does not parse: %v", err)
	}
	if cfg.General.LogLevel != mihomoLog.SILENT {
		t.Fatalf("teardown config level = %v, want silent", cfg.General.LogLevel)
	}
	if cfg.DNS.Enable {
		t.Fatal("teardown enabled mihomo's default DNS servers")
	}
}

func TestHandleMihomoStart_RefusesRawConfigInPool(t *testing.T) {
	var codes []int32
	setStatusSink(func(code int32, _ string) { codes = append(codes, code) })
	defer setStatusSink(nil)

	ctl := &CoreController{}
	got := ctl.HandleMihomoStart(EngineStartRequest{Config: rawINIConfig + "\nhysteria2://p@h:443"})

	if got != glitchCoreResultError || len(codes) != 1 || codes[0] != EngineError {
		t.Fatalf("result = %d, events = %v; want error and one EngineError", got, codes)
	}
}

// A dial armed after a stop raced the start still belongs to the start's
// session, so it refuses.
func TestMihomoTunnelDial_RefusesOnceItsStartsSessionEnded(t *testing.T) {
	s := &engineSession{}
	s.end()
	dial := s.mihomoTunnelDial("")
	if conn, err := dial(context.Background(), "tcp", "example.com:443"); err == nil {
		_ = conn.Close()
		t.Fatal("a dial from an ended session must not reach mihomo's tunnel")
	}
}

func TestGeoHome_RefusesWithoutADir(t *testing.T) {
	t.Setenv(xrayAsset, "")
	_, err := geoHome("")
	if err == nil || !strings.Contains(err.Error(), "geoAssetsDir") {
		t.Fatalf("geoHome(\"\") = %v, want an error naming geoAssetsDir", err)
	}
}

// mihomo takes the strategies it can carry and fails the start on any other.
func TestMihomoBuild_TakesTheStrategiesItCarries(t *testing.T) {
	mihomoTestHome(t)
	for strategy, want := range map[string]string{"": "", "asis": "AsIs", "ipifnonmatch": "IPIfNonMatch", "ipondemand": "refused", "bogus": "refused"} {
		run := newMihomoRun(&engineSession{links: []string{mihomoSessionTestLink}, opts: engineOpts{
			geoAssetsDir: mihomoHomeDir,
			routing:      routing.Profile{DomainStrategy: strategy},
		}})
		run.inbound = mihomoTunnelInbound(&run.session.opts.dns, false)
		err := run.build()
		got := run.session.opts.routing.DomainStrategy
		if err != nil {
			got = "refused"
		}
		if got != want || err != nil && !strings.Contains(err.Error(), "invalid domainStrategy") {
			t.Errorf("%q: %s, %v; want %s", strategy, got, err, want)
		}
		run.close()
	}
}
