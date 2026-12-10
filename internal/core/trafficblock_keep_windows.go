//go:build windows

package core

import (
	"errors"
	"runtime"
	"time"

	"golang.org/x/sys/windows"
)

// The wait timer is armed under trafficBlockMu. A callback whose generation
// is no longer current does nothing: a keep, a turn-off, a replacement or a
// service exit owns the block instead. The provider still carries an unkept
// turn-on, so the next start puts it back if this process does not.
var (
	trafficBlockWaitGen   uint64
	trafficBlockWaitTimer *time.Timer
	// trafficBlockStored reads the provider. The service sets it. A nil
	// reader leaves a replay on the in-memory block, which is what tests do.
	trafficBlockStored func() (trafficBlockRecord, error)
)

func trafficBlockAwaitingSeconds(now time.Time) int {
	if !trafficBlock.record.Awaiting || !trafficBlock.deadline.After(now) {
		return 0
	}
	return keepSecondsLeft(trafficBlock.deadline, now)
}

func currentTrafficBlockView() trafficBlockView {
	return trafficBlockView{
		Known:    trafficBlock.known,
		On:       trafficBlock.known && trafficBlock.on,
		Local:    trafficBlock.local,
		Record:   trafficBlock.record,
		Deadline: trafficBlock.deadline,
	}
}

func disarmTrafficBlockWaitLocked() {
	trafficBlockWaitGen++
	if trafficBlockWaitTimer != nil {
		trafficBlockWaitTimer.Stop()
		trafficBlockWaitTimer = nil
	}
}

func armTrafficBlockWaitLocked(d time.Duration) {
	disarmTrafficBlockWaitLocked()
	trafficBlockWaitGen++
	gen := trafficBlockWaitGen
	trafficBlockWaitTimer = time.AfterFunc(d, func() { expireTrafficBlockWait(gen) })
}

func forgetTrafficBlockWaitLocked() {
	disarmTrafficBlockWaitLocked()
	trafficBlock.record = trafficBlockRecord{}
	trafficBlock.deadline = time.Time{}
}

func expireTrafficBlockWait(gen uint64) {
	trafficBlockMu.Lock()
	defer trafficBlockMu.Unlock()
	if gen != trafficBlockWaitGen || !trafficBlock.record.Awaiting {
		return
	}
	change, ok := expireTrafficBlock(currentTrafficBlockView(), time.Now())
	if !ok {
		return
	}
	if err := performTrafficBlockChangeLocked(change); err != nil {
		if errors.Is(err, errTrafficBlockNeedsRestart) || errors.Is(err, errTrafficBlockNotAutomatic) {
			return
		}
		armTrafficBlockWaitLocked(time.Second)
	}
}

func performTrafficBlockChangeLocked(change trafficBlockChange) error {
	var spec outsideTunnelSpec
	switch change.Kind {
	case trafficBlockInstall:
		if err := applyTrafficBlockLocked(change.View.Local, change.View.Record); err != nil {
			if errors.Is(err, errTrafficBlockNeedsRestart) || errors.Is(err, errTrafficBlockNotAutomatic) {
				publishTrafficBlockRefusal(change.View.Local, err)
			} else {
				publishTrafficBlockLocked(heldOn(), heldLocal(), err, change.Force)
			}
			return err
		}
		spec = trafficBlock.spec
	case trafficBlockDelete:
		if err := deleteTrafficBlock(); err != nil {
			publishTrafficBlockLocked(heldOn(), heldLocal(), err, change.Force)
			return err
		}
	case trafficBlockTombstone:
		if err := installTrafficBlockTombstone(change.View.Record); err != nil {
			publishTrafficBlockLocked(heldOn(), heldLocal(), err, change.Force)
			return err
		}
	case trafficBlockLeave:
		spec = trafficBlock.spec
	default:
		return nil
	}
	disarmTrafficBlockWaitLocked()
	trafficBlock.known = true
	trafficBlock.on = change.View.On
	trafficBlock.local = change.View.Local
	trafficBlock.record = change.View.Record
	trafficBlock.deadline = change.View.Deadline
	switch change.Kind {
	case trafficBlockInstall:
		trafficBlock.spec = spec
	case trafficBlockLeave:
	default:
		trafficBlock.spec = outsideTunnelSpec{}
	}
	if change.Arm > 0 {
		armTrafficBlockWaitLocked(change.Arm)
	}
	if change.Publish {
		publishTrafficBlockNoticeLocked(change.Event, nil, change.Force, change.Once)
	}
	return nil
}

func installTrafficBlockTombstone(rec trafficBlockRecord) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("the traffic block needs an elevated process")
	}
	engine, err := openStaticWFP()
	if err != nil {
		return err
	}
	defer procFwpmEngineClose.Call(uintptr(engine))
	var pin runtime.Pinner
	defer pin.Unpin()
	users := map[string]*userSD{}
	err = wfpTxn(engine, func() error {
		_, err := commitSettledRecord(engine, rec, users, &pin)
		return err
	})
	runtime.KeepAlive(users)
	return err
}

// commitSettledRecord writes a restored block inside the caller's transaction.
// A tombstone keeps the provider and none of the filters.
func commitSettledRecord(engine windows.Handle, rec trafficBlockRecord, users map[string]*userSD, pin *runtime.Pinner) (outsideTunnelSpec, error) {
	if rec.Tombstone || !rec.Choice {
		if err := deleteOutsideTunnelObjects(engine); err != nil {
			return outsideTunnelSpec{}, err
		}
		if rec.Present {
			if err := addTrafficBlockProvider(engine, rec); err != nil {
				return outsideTunnelSpec{}, err
			}
		}
		return outsideTunnelSpec{}, nil
	}
	if err := refuseUnlessAutomatic(); err != nil {
		return outsideTunnelSpec{}, err
	}
	sid, err := currentServiceSID()
	if err != nil {
		return outsideTunnelSpec{}, err
	}
	spec := liveServiceSpec(trafficBlockSpec(sid, rec.Local), sid)
	if err := writeTrafficBlock(engine, spec, rec, users, pin); err != nil {
		return outsideTunnelSpec{}, err
	}
	return spec, nil
}

func adoptTrafficBlockViewLocked(view trafficBlockView, spec outsideTunnelSpec) {
	disarmTrafficBlockWaitLocked()
	trafficBlock.known = true
	trafficBlock.on = view.On
	trafficBlock.local = view.Local
	trafficBlock.record = view.Record
	trafficBlock.deadline = time.Time{}
	trafficBlock.spec = spec
}

func readStoredTrafficBlock() (trafficBlockRecord, error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return trafficBlockRecord{}, errors.New("the traffic block needs an elevated service")
	}
	engine, err := openStaticWFP()
	if err != nil {
		return trafficBlockRecord{}, err
	}
	defer procFwpmEngineClose.Call(uintptr(engine))
	return readTrafficBlockProvider(engine)
}

// revertStoredTrafficBlockLocked puts back a wait a previous process left.
// It does not publish: the caller delivers notKept when a client is asking,
// and the start publishes the restored state itself.
func revertStoredTrafficBlockLocked(rec trafficBlockRecord) error {
	if !rec.Awaiting {
		return nil
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		err := errors.New("the traffic block needs an elevated service")
		publishTrafficBlockLocked(heldOn(), heldLocal(), err, true)
		return err
	}
	engine, err := openStaticWFP()
	if err != nil {
		publishTrafficBlockLocked(heldOn(), heldLocal(), err, true)
		return err
	}
	defer procFwpmEngineClose.Call(uintptr(engine))
	var pin runtime.Pinner
	defer pin.Unpin()
	users := map[string]*userSD{}
	var view trafficBlockView
	var spec outsideTunnelSpec
	var did bool
	err = wfpTxn(engine, func() error {
		current, readErr := readTrafficBlockProvider(engine)
		if readErr != nil {
			return readErr
		}
		if !current.Awaiting {
			return nil
		}
		settled, _, ok := settleAwaitingTrafficBlock(current)
		if !ok {
			return nil
		}
		written, writeErr := commitSettledRecord(engine, settled.Record, users, &pin)
		if writeErr != nil {
			return writeErr
		}
		view = settled
		spec = written
		did = true
		return nil
	})
	runtime.KeepAlive(users)
	if err != nil {
		publishTrafficBlockLocked(heldOn(), heldLocal(), err, true)
		return err
	}
	if did {
		adoptTrafficBlockViewLocked(view, spec)
	}
	return nil
}

func preservedTrafficBlockRecord(local bool) trafficBlockRecord {
	rec := trafficBlock.record
	if !rec.Present || rec.Tombstone || !rec.Choice {
		return trafficBlockRecord{Present: true, Choice: true, Local: local}
	}
	rec.Local = local
	return rec
}
