package main

import (
	"os"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
)

func TestMain(m *testing.M) {
	core.SetServiceIPC(false)
	os.Exit(m.Run())
}

// Posting without the VM's functions would end the process.
func TestStatusPort_RefusedBeforeTheDartApiIsReady(t *testing.T) {
	if postStatusToPort(1, core.EngineConnecting, "[Xray] Connecting") {
		t.Fatal("an event was taken with nothing to post it")
	}
}

// Every isolate initializes the API when it loads the library. That takes
// nothing from the isolate that hears the core.
func TestInitDartApiDL_KeepsTheStatusPort(t *testing.T) {
	core.Initialize()
	dartApiReady.Store(true) // There is no Dart VM here to take the functions from.
	t.Cleanup(func() { dartApiReady.Store(false) })
	heard := make(chan struct{}, 2)
	core.RegisterStatusPort(1, func(_ int64, code int32, _ string) bool {
		if code == core.EngineStopRejectedNotRunning {
			heard <- struct{}{}
		}
		return true
	})
	t.Cleanup(func() { core.RegisterStatusPort(0, nil) })

	InitDartApiDL(nil)
	// Whichever engine this build links says that it does not run.
	core.EngineStop("xray")
	core.EngineStop("mihomo")
	select {
	case <-heard:
	case <-time.After(5 * time.Second):
		t.Fatal("the port lost the events that came after InitDartApiDL")
	}
}
