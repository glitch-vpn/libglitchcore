package core

import (
	"errors"
	"fmt"
	"net/netip"
	"time"
)

const trafficBlockSinkName = "Glitch Kill Switch"

type trafficBlockSink interface {
	Intact() bool
	Close() error
}

type trafficBlockAdapterOS interface {
	openSink([]netip.Prefix) (trafficBlockSink, error)
	openPermit() (func(), error)
}

// The service serializes this order under trafficBlockMu.
type trafficBlockAdapter struct {
	os          trafficBlockAdapterOS
	sink        trafficBlockSink
	closePermit func()
	rulesReady  bool
	retryAfter  time.Time
	problem     error
}

var blockAdapter trafficBlockAdapter

func (a *trafficBlockAdapter) pause() {
	if a.closePermit != nil {
		a.closePermit()
		a.closePermit = nil
	}
}

func (a *trafficBlockAdapter) unpark() error {
	a.pause()
	if a.sink == nil {
		return nil
	}
	err := a.sink.Close()
	a.sink = nil
	return err
}

func (a *trafficBlockAdapter) reconcile(on bool, now time.Time) error {
	if !on {
		a.rulesReady = false
		a.retryAfter = time.Time{}
		a.problem = a.unpark()
		return a.problem
	}
	if a.os == nil {
		return nil
	}
	if !a.rulesReady {
		a.pause()
		return a.problem
	}
	if now.Before(a.retryAfter) && a.closePermit == nil {
		return a.problem
	}
	if a.sink != nil && !a.sink.Intact() {
		a.problem = errors.Join(errors.New("the kill switch adapter lost its interface or routes"), a.unpark())
		a.retryAfter = now.Add(time.Second)
	}
	if now.Before(a.retryAfter) {
		return a.problem
	}
	if a.sink == nil {
		sink, err := a.os.openSink(parkedRoutes(true, false, nil))
		if err == nil {
			a.sink = sink
			if !sink.Intact() {
				err = errors.New("its interface or routes are missing")
			}
		}
		if err != nil {
			a.problem = fmt.Errorf("park the kill switch adapter: %w", err)
			a.retryAfter = now.Add(time.Second)
			return a.problem
		}
	}
	if a.closePermit == nil {
		closePermit, err := a.os.openPermit()
		if err != nil {
			a.problem = fmt.Errorf("permit virtual traffic through the parked adapter: %w", err)
			a.retryAfter = now.Add(time.Second)
			return a.problem
		}
		a.closePermit = closePermit
	}
	a.problem = nil
	a.retryAfter = time.Time{}
	return nil
}
