package core

import (
	"crypto/rand"
	"encoding/binary"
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

// errTrafficBlockTrial is a keep that names no trial, or a trial other than
// the one the waiting event carried. It is a bad request.
var errTrafficBlockTrial = errors.New("the traffic block keep names another trial")

// The choice provider stores the installed block. Byte 0 bit 0 is
// localNetworks, the same byte a block stored before the keep used.
// The keep provider stores a wait, its trial and the one-time mark.
// Nothing references it, so replacing it leaves the filters and the
// sublayer named by the choice provider. A missing keep provider is
// nothing waiting and no mark. Repair deletes both.
const (
	trafficBlockDataLocal       byte = 1 << 0
	trafficBlockFlagAwaiting    byte = 1 << 0
	trafficBlockFlagRevertOn    byte = 1 << 1
	trafficBlockFlagRevertLocal byte = 1 << 2
	trafficBlockFlagNotKept     byte = 1 << 3
	trafficBlockFlagTombstone   byte = 1 << 4
)

// trafficBlockRecord is the block's stored state. Choice and Local are the
// choice provider. Awaiting is a turn-on not yet kept; the filters are
// already the new block, and Revert* is the state from before the first
// unkept change. Trial is that wait's id. Tombstone is only the one-time
// notKept mark after a restore to off, and it is the keep provider alone.
type trafficBlockRecord struct {
	Present     bool
	Choice      bool
	Local       bool
	Awaiting    bool
	RevertOn    bool
	RevertLocal bool
	NotKept     bool
	Tombstone   bool
	Trial       uint64
}

func (r trafficBlockRecord) hasKeepState() bool {
	return r.Awaiting || r.NotKept || r.Tombstone
}

// choiceData is the choice provider. Flags are not its data: a block stored
// with them in the second byte is still only the installed choice.
func (r trafficBlockRecord) choiceData() []byte {
	if !r.Present || r.Tombstone || !r.Choice {
		return nil
	}
	if r.Local {
		return []byte{trafficBlockDataLocal}
	}
	return []byte{0}
}

// keepData is the keep provider. Nil is nothing waiting and no mark.
func (r trafficBlockRecord) keepData() []byte {
	if !r.hasKeepState() {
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
	data := []byte{b0, flags}
	if r.Trial != 0 {
		var trial [8]byte
		binary.LittleEndian.PutUint64(trial[:], r.Trial)
		data = append(data, trial[:]...)
	}
	return data
}

func decodeTrafficBlockChoice(data []byte) trafficBlockRecord {
	rec := trafficBlockRecord{Present: true, Choice: true}
	if len(data) > 0 && data[0]&trafficBlockDataLocal != 0 {
		rec.Local = true
	}
	return rec
}

func decodeTrafficBlockKeep(data []byte) trafficBlockRecord {
	if len(data) < 2 {
		return trafficBlockRecord{}
	}
	rec := trafficBlockRecord{Present: true, Choice: true}
	rec.Local = data[0]&trafficBlockDataLocal != 0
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
	if len(data) >= 10 {
		rec.Trial = binary.LittleEndian.Uint64(data[2:10])
	}
	if !rec.hasKeepState() {
		return trafficBlockRecord{}
	}
	return rec
}

// combineTrafficBlockRecords is one read of both providers. The choice
// provider names the installed block. Keep flags come from the keep
// provider; a missing one adds none.
func combineTrafficBlockRecords(choice, keep trafficBlockRecord) trafficBlockRecord {
	if !choice.Present {
		if keep.hasKeepState() {
			return keep
		}
		return trafficBlockRecord{}
	}
	out := choice
	if keep.Tombstone {
		out.NotKept = true
		return out
	}
	out.Awaiting = keep.Awaiting
	out.RevertOn = keep.RevertOn
	out.RevertLocal = keep.RevertLocal
	out.NotKept = keep.NotKept
	out.Trial = keep.Trial
	return out
}

// trafficBlockView is the block the keep decisions read. Deadline is the
// service's clock; it is not stored in the provider. A restart does not
// resume a countdown: the stored wait is put back instead. Trial is the
// id the waiting event named. NextTrial is the next id this process will
// hand out, so a replaced wait cannot be confirmed by the previous id.
type trafficBlockView struct {
	Known     bool
	On        bool
	Local     bool
	Record    trafficBlockRecord
	Deadline  time.Time
	Trial     uint64
	NextTrial uint64
}

// What a decision does to the filters.
const (
	trafficBlockLeave = iota
	trafficBlockInstall
	trafficBlockDelete
	trafficBlockTombstone
	trafficBlockStamp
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

// at starts the keep window at committed. The decision itself leaves the
// deadline empty: a slow install must not spend the seconds before it lands.
func (c trafficBlockChange) at(committed time.Time) trafficBlockChange {
	if c.Arm <= 0 {
		return c
	}
	c.View.Deadline = committed.Add(c.Arm)
	c.Event.AwaitingKeep = keepSecondsLeft(c.View.Deadline, committed)
	c.Event.Trial = c.View.Trial
	return c
}

// trafficBlockMarkRewrite is what clearing the one-time mark writes.
// The filters stay, still named by the choice provider. The provider
// replaced is the keep record.
func trafficBlockMarkRewrite() (filters, provider bool) {
	return false, true
}

// trafficBlockTrialNonce is the base of the first trial id this process
// hands out. A counter from 1 would let a keep sent before a restart
// confirm the new process's first trial.
var trafficBlockTrialNonce = newTrafficBlockTrialNonce()

const maxTrafficBlockTrial = 1<<53 - 1

func newTrafficBlockTrialNonce() uint64 {
	const fallback = 0x6c1c7b01794a6e91 & maxTrafficBlockTrial
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return fallback
	}
	n := binary.LittleEndian.Uint64(buf[:]) & maxTrafficBlockTrial
	if n == 0 || n == maxTrafficBlockTrial {
		return fallback
	}
	return n
}

func nextTrafficBlockTrial(view trafficBlockView) (trial, next uint64) {
	base := view.NextTrial
	if base == 0 || base > maxTrafficBlockTrial {
		base = trafficBlockTrialNonce
	}
	trial = base + 1
	if trial > maxTrafficBlockTrial {
		trial = 1
	}
	return trial, trial
}

// changeTrafficBlock decides one request. A keep names the trial the waiting
// event carried and no new block. on false is a turn-off even when keep is
// set. A deadline arms a wait only when the block turns on, or when one is
// already waiting, and the state restored stays the one from before the
// first unkept change. The deadline itself is empty until at.
func changeTrafficBlock(view trafficBlockView, req trafficBlockRequest, now time.Time) (trafficBlockChange, error) {
	if !req.On {
		return trafficBlockChange{
			View:    trafficBlockView{Known: true, NextTrial: view.NextTrial},
			Kind:    trafficBlockDelete,
			Event:   trafficBlockEvent{On: false, LocalNetworks: req.LocalNetworks},
			Publish: true,
			Force:   true,
		}, nil
	}
	if req.Keep {
		if !view.Record.Awaiting || !view.Deadline.After(now) {
			return trafficBlockChange{}, errTrafficBlockNoKeep
		}
		if req.Trial == 0 || req.Trial > maxTrafficBlockTrial || req.Trial != view.Trial {
			return trafficBlockChange{}, errTrafficBlockTrial
		}
		next := view
		next.Known = true
		next.On = true
		next.Deadline = time.Time{}
		next.Trial = 0
		next.Record = trafficBlockRecord{Present: true, Choice: true, Local: view.Local}
		return trafficBlockChange{
			View:    next,
			Kind:    trafficBlockInstall,
			Event:   trafficBlockEvent{On: true, LocalNetworks: view.Local},
			Publish: true,
			Force:   true,
		}, nil
	}
	if req.KeepWithinSeconds > 0 && (!view.On || view.Record.Awaiting) {
		next := view
		next.Known = true
		next.On = true
		next.Local = req.LocalNetworks
		next.Deadline = time.Time{}
		next.Trial, next.NextTrial = nextTrafficBlockTrial(view)
		if !view.Record.Awaiting {
			next.Record = trafficBlockRecord{
				Present:     true,
				Choice:      true,
				Local:       req.LocalNetworks,
				Awaiting:    true,
				RevertOn:    view.Known && view.On,
				RevertLocal: view.Local,
				Trial:       next.Trial,
			}
		} else {
			next.Record.Present = true
			next.Record.Choice = true
			next.Record.Local = req.LocalNetworks
			next.Record.Awaiting = true
			next.Record.Tombstone = false
			next.Record.NotKept = false
			next.Record.Trial = next.Trial
		}
		return trafficBlockChange{
			View:    next,
			Kind:    trafficBlockInstall,
			Event:   trafficBlockEvent{On: true, LocalNetworks: req.LocalNetworks, AwaitingKeep: req.KeepWithinSeconds, Trial: next.Trial},
			Publish: true,
			Force:   true,
			Arm:     time.Duration(req.KeepWithinSeconds) * time.Second,
		}, nil
	}
	return trafficBlockChange{
		View: trafficBlockView{
			Known:     true,
			On:        true,
			Local:     req.LocalNetworks,
			Record:    trafficBlockRecord{Present: true, Choice: true, Local: req.LocalNetworks},
			NextTrial: view.NextTrial,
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
			Known:     true,
			On:        true,
			Local:     view.Record.RevertLocal,
			Record:    trafficBlockRecord{Present: true, Choice: true, Local: view.Record.RevertLocal},
			NextTrial: view.NextTrial,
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
		View:    trafficBlockView{Known: true, NextTrial: view.NextTrial},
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

// deliverTrafficBlockNotKept emits notKept and leaves the mark. The mark is
// cleared by acknowledgeTrafficBlockNotKept once a subscribed client has
// been sent the event. A replay that nobody received leaves it in place.
func deliverTrafficBlockNotKept(view trafficBlockView) (trafficBlockChange, bool) {
	if !view.Record.NotKept {
		return trafficBlockChange{}, false
	}
	return trafficBlockChange{
		View:    view,
		Kind:    trafficBlockLeave,
		Event:   trafficBlockEvent{On: view.On, LocalNetworks: view.Local, NotKept: true},
		Publish: true,
		Force:   true,
	}, true
}

// planTrafficBlockRefresh decides a permit refresh from one read of the
// choice provider. An absent one is forgotten and not written, so a repair
// that removed it is not undone. The keep provider is not that read. A
// present block that already has the permit is left. A present block whose
// permit changed is written in that same read. ready is false when the new
// permit cannot be named; a present block then fails and nothing is written.
func planTrafficBlockRefresh(present, unchanged, ready bool) (write, forget, failed bool) {
	if !present {
		return false, true, false
	}
	if !ready {
		return false, false, true
	}
	if unchanged {
		return false, false, false
	}
	return true, false, false
}

// acknowledgeTrafficBlockNotKept drops the one-time mark after the event
// was sent. It does not publish: the client already has the event.
func acknowledgeTrafficBlockNotKept(view trafficBlockView) (trafficBlockChange, bool) {
	if !view.Record.NotKept {
		return trafficBlockChange{}, false
	}
	if view.Record.Tombstone {
		return trafficBlockChange{
			View: trafficBlockView{Known: true, NextTrial: view.NextTrial},
			Kind: trafficBlockDelete,
		}, true
	}
	next := view
	next.Known = true
	next.Trial = 0
	next.Record.NotKept = false
	next.Record.Tombstone = false
	next.Record.Trial = 0
	next.Record.Present = true
	next.Record.Choice = true
	kind := trafficBlockInstall
	if !view.On {
		// The choice stays in the provider and the filters stay absent.
		kind = trafficBlockStamp
	}
	return trafficBlockChange{View: next, Kind: kind}, true
}
