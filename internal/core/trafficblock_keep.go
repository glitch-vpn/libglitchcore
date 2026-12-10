package core

import (
	"errors"
	"time"
)

// A turn-on may name keepWithinSeconds. The block is applied at once and
// put back if the same request does not come back with keep in that time.
// The service holds the timer. 0 means the request did not name one.
const (
	trafficBlockKeepMin = 1
	trafficBlockKeepMax = 60
)

// errTrafficBlockKeepWindow is a keepWithinSeconds outside 1-60, or a keep
// sent together with one. Both are a bad request.
var errTrafficBlockKeepWindow = errors.New("keepWithinSeconds must be from 1 to 60")

// errTrafficBlockNoKeep is a keep when nothing is waiting. It is a bad request.
var errTrafficBlockNoKeep = errors.New("no traffic block change is waiting to be kept")

// Provider data. Byte 0 bit 0 is localNetworks of the installed block, the
// same byte a block stored before the keep used. Byte 1, when the wait or
// the one-time mark needs it, holds the rest. Repair deletes the provider,
// and the mark with it.
const (
	trafficBlockDataLocal       byte = 1 << 0
	trafficBlockFlagAwaiting    byte = 1 << 0
	trafficBlockFlagRevertOn    byte = 1 << 1
	trafficBlockFlagRevertLocal byte = 1 << 2
	trafficBlockFlagNotKept     byte = 1 << 3
	trafficBlockFlagTombstone   byte = 1 << 4
)

// trafficBlockRecord is the provider's data. Choice is a block the user
// stored. Awaiting is a turn-on not yet kept; the filters are already the
// new block, and Revert* is the state from before the first unkept change.
// Tombstone is only the one-time notKept mark after a restore to off.
type trafficBlockRecord struct {
	Present     bool
	Choice      bool
	Local       bool
	Awaiting    bool
	RevertOn    bool
	RevertLocal bool
	NotKept     bool
	Tombstone   bool
}

func (r trafficBlockRecord) encode() []byte {
	if !r.Present {
		return nil
	}
	var flags byte
	if r.Awaiting {
		flags |= trafficBlockFlagAwaiting
	}
	if r.RevertOn {
		flags |= trafficBlockFlagRevertOn
	}
	if r.RevertLocal {
		flags |= trafficBlockFlagRevertLocal
	}
	if r.NotKept {
		flags |= trafficBlockFlagNotKept
	}
	if r.Tombstone {
		flags |= trafficBlockFlagTombstone
	}
	b0 := byte(0)
	if r.Local && !r.Tombstone {
		b0 = trafficBlockDataLocal
	}
	if flags == 0 {
		return []byte{b0}
	}
	return []byte{b0, flags}
}

func decodeTrafficBlockRecord(data []byte) trafficBlockRecord {
	rec := trafficBlockRecord{Present: true, Choice: true}
	if len(data) == 0 {
		return rec
	}
	rec.Local = data[0]&trafficBlockDataLocal != 0
	if len(data) < 2 {
		return rec
	}
	flags := data[1]
	rec.Awaiting = flags&trafficBlockFlagAwaiting != 0
	rec.RevertOn = flags&trafficBlockFlagRevertOn != 0
	rec.RevertLocal = flags&trafficBlockFlagRevertLocal != 0
	rec.NotKept = flags&trafficBlockFlagNotKept != 0
	if flags&trafficBlockFlagTombstone != 0 {
		rec.Tombstone = true
		rec.Choice = false
		rec.Local = false
		rec.Awaiting = false
	}
	return rec
}

// trafficBlockView is the block the keep decisions read. Deadline is the
// service's clock; it is not stored in the provider. A restart does not
// resume a countdown: the stored wait is put back instead.
type trafficBlockView struct {
	Known    bool
	On       bool
	Local    bool
	Record   trafficBlockRecord
	Deadline time.Time
}

// What a decision does to the filters.
const (
	trafficBlockLeave = iota
	trafficBlockInstall
	trafficBlockDelete
	trafficBlockTombstone
)

// trafficBlockChange is one transition. Once emits NotKept and caches the
// event without it, so a replay does not say it again.
type trafficBlockChange struct {
	View    trafficBlockView
	Kind    int
	Event   trafficBlockEvent
	Publish bool
	Force   bool
	Once    bool
	Arm     time.Duration
}

func keepSecondsLeft(deadline, now time.Time) int {
	if !deadline.After(now) {
		return 1
	}
	left := int((deadline.Sub(now) + time.Second - 1) / time.Second)
	if left < 1 {
		return 1
	}
	if left > trafficBlockKeepMax {
		return trafficBlockKeepMax
	}
	return left
}

// changeTrafficBlock decides one request. A keep names no new block: it
// confirms the one already applied. A turn-off never waits. A deadline arms
// a wait only when the block turns on, or when one is already waiting, and
// the state restored stays the one from before the first unkept change.
func changeTrafficBlock(view trafficBlockView, req trafficBlockRequest, now time.Time) (trafficBlockChange, error) {
	if req.Keep {
		if !view.Record.Awaiting || !view.Deadline.After(now) {
			return trafficBlockChange{}, errTrafficBlockNoKeep
		}
		next := view
		next.Known = true
		next.On = true
		next.Deadline = time.Time{}
		next.Record = trafficBlockRecord{Present: true, Choice: true, Local: view.Local}
		return trafficBlockChange{
			View:    next,
			Kind:    trafficBlockInstall,
			Event:   trafficBlockEvent{On: true, LocalNetworks: view.Local},
			Publish: true,
			Force:   true,
		}, nil
	}
	if !req.On {
		return trafficBlockChange{
			View:    trafficBlockView{Known: true},
			Kind:    trafficBlockDelete,
			Event:   trafficBlockEvent{On: false, LocalNetworks: req.LocalNetworks},
			Publish: true,
			Force:   true,
		}, nil
	}
	if req.KeepWithinSeconds > 0 && (!view.On || view.Record.Awaiting) {
		next := view
		next.Known = true
		next.On = true
		next.Local = req.LocalNetworks
		next.Deadline = now.Add(time.Duration(req.KeepWithinSeconds) * time.Second)
		if !view.Record.Awaiting {
			next.Record = trafficBlockRecord{
				Present:     true,
				Choice:      true,
				Local:       req.LocalNetworks,
				Awaiting:    true,
				RevertOn:    view.Known && view.On,
				RevertLocal: view.Local,
			}
		} else {
			next.Record.Present = true
			next.Record.Choice = true
			next.Record.Local = req.LocalNetworks
			next.Record.Awaiting = true
			next.Record.Tombstone = false
			next.Record.NotKept = false
		}
		return trafficBlockChange{
			View:    next,
			Kind:    trafficBlockInstall,
			Event:   trafficBlockEvent{On: true, LocalNetworks: req.LocalNetworks, AwaitingKeep: req.KeepWithinSeconds},
			Publish: true,
			Force:   true,
			Arm:     time.Duration(req.KeepWithinSeconds) * time.Second,
		}, nil
	}
	return trafficBlockChange{
		View: trafficBlockView{
			Known:  true,
			On:     true,
			Local:  req.LocalNetworks,
			Record: trafficBlockRecord{Present: true, Choice: true, Local: req.LocalNetworks},
		},
		Kind:    trafficBlockInstall,
		Event:   trafficBlockEvent{On: true, LocalNetworks: req.LocalNetworks},
		Publish: true,
		Force:   true,
	}, nil
}

// expireTrafficBlock puts an unkept turn-on back. The event carries notKept
// once; the cached state does not.
func expireTrafficBlock(view trafficBlockView, now time.Time) (trafficBlockChange, bool) {
	if !view.Record.Awaiting || now.Before(view.Deadline) {
		return trafficBlockChange{}, false
	}
	if view.Record.RevertOn {
		next := trafficBlockView{
			Known:  true,
			On:     true,
			Local:  view.Record.RevertLocal,
			Record: trafficBlockRecord{Present: true, Choice: true, Local: view.Record.RevertLocal},
		}
		return trafficBlockChange{
			View:    next,
			Kind:    trafficBlockInstall,
			Event:   trafficBlockEvent{On: true, LocalNetworks: view.Record.RevertLocal, NotKept: true},
			Publish: true,
			Once:    true,
		}, true
	}
	return trafficBlockChange{
		View:    trafficBlockView{Known: true},
		Kind:    trafficBlockDelete,
		Event:   trafficBlockEvent{NotKept: true},
		Publish: true,
		Once:    true,
	}, true
}

// settleAwaitingTrafficBlock is a service start that found a wait. The block
// is put back and the one-time mark is stored. The start's own event does
// not carry notKept: a client hears it the first time it asks.
func settleAwaitingTrafficBlock(rec trafficBlockRecord) (trafficBlockView, trafficBlockChange, bool) {
	if !rec.Present || !rec.Awaiting {
		return trafficBlockView{}, trafficBlockChange{}, false
	}
	if rec.RevertOn {
		next := trafficBlockView{
			Known: true,
			On:    true,
			Local: rec.RevertLocal,
			Record: trafficBlockRecord{
				Present: true,
				Choice:  true,
				Local:   rec.RevertLocal,
				NotKept: true,
			},
		}
		return next, trafficBlockChange{
			View:    next,
			Kind:    trafficBlockInstall,
			Event:   trafficBlockEvent{On: true, LocalNetworks: rec.RevertLocal},
			Publish: true,
		}, true
	}
	next := trafficBlockView{
		Known: true,
		Record: trafficBlockRecord{
			Present:   true,
			NotKept:   true,
			Tombstone: true,
		},
	}
	return next, trafficBlockChange{
		View:    next,
		Kind:    trafficBlockTombstone,
		Event:   trafficBlockEvent{},
		Publish: true,
	}, true
}

// deliverTrafficBlockNotKept is the first client ask after a restore the
// client did not see. A second ask finds nothing to deliver.
func deliverTrafficBlockNotKept(view trafficBlockView) (trafficBlockChange, bool) {
	if !view.Record.NotKept {
		return trafficBlockChange{}, false
	}
	event := trafficBlockEvent{On: view.On, LocalNetworks: view.Local, NotKept: true}
	if view.Record.Tombstone {
		return trafficBlockChange{
			View:    trafficBlockView{Known: true},
			Kind:    trafficBlockDelete,
			Event:   event,
			Publish: true,
			Force:   true,
			Once:    true,
		}, true
	}
	// A choice that is not in effect stays in the provider. Deleting it
	// would drop the mark a later start still has to report.
	if !view.On {
		next := view
		next.Record.NotKept = false
		return trafficBlockChange{
			View:    next,
			Kind:    trafficBlockLeave,
			Event:   event,
			Publish: true,
			Force:   true,
			Once:    true,
		}, true
	}
	next := view
	next.Known = true
	next.Record.NotKept = false
	next.Record.Tombstone = false
	next.Record.Present = true
	next.Record.Choice = true
	return trafficBlockChange{
		View:    next,
		Kind:    trafficBlockInstall,
		Event:   event,
		Publish: true,
		Force:   true,
		Once:    true,
	}, true
}
