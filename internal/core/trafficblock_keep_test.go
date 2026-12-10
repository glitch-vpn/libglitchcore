package core

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestTrafficBlockTrialDoesNotRestartAtOne(t *testing.T) {
	now := time.Unix(1_000, 0)
	fresh, err := changeTrafficBlock(trafficBlockView{}, trafficBlockRequest{On: true, KeepWithinSeconds: 15}, now)
	if err != nil {
		t.Fatal(err)
	}
	fresh = fresh.at(now)
	if _, err := changeTrafficBlock(fresh.View, trafficBlockRequest{On: true, Keep: true, Trial: 1}, now.Add(time.Second)); !errors.Is(err, errTrafficBlockTrial) {
		t.Fatalf("a keep for trial 1 confirmed a new process's trial %d: %v", fresh.View.Trial, err)
	}
}

func TestTrafficBlockTrialFitsJSONNumbers(t *testing.T) {
	trial, next := nextTrafficBlockTrial(trafficBlockView{NextTrial: maxTrafficBlockTrial - 1})
	if trial != maxTrafficBlockTrial || next != trial {
		t.Fatalf("at the limit: trial %d, next %d", trial, next)
	}
	payload, err := json.Marshal(trial)
	if err != nil {
		t.Fatal(err)
	}
	var number float64
	if err := json.Unmarshal(payload, &number); err != nil || uint64(number) != trial {
		t.Fatalf("JSON round trip: %v, %v, want %d", number, err, trial)
	}
	if wrapped, _ := nextTrafficBlockTrial(trafficBlockView{NextTrial: next}); wrapped != 1 {
		t.Fatalf("after the limit: trial %d, want 1", wrapped)
	}
	fresh, _ := nextTrafficBlockTrial(trafficBlockView{})
	legacy, _ := nextTrafficBlockTrial(trafficBlockView{NextTrial: 1 << 63})
	if legacy != fresh {
		t.Fatalf("after an old trial: %d, want %d", legacy, fresh)
	}
}

func TestTrafficBlockMarkClearLeavesTheFilters(t *testing.T) {
	filters, provider := trafficBlockMarkRewrite()
	if filters || !provider {
		t.Fatalf("clearing the mark rewrites filters=%t provider=%t", filters, provider)
	}
}

func TestTrafficBlockKeepWindow(t *testing.T) {
	var request trafficBlockRequest
	if err := json.Unmarshal([]byte(`{"on":true,"keepWithinSeconds":15}`), &request); err != nil || !request.On || request.KeepWithinSeconds != 15 || request.Keep {
		t.Fatalf("deadline = %+v, %v", request, err)
	}
	if err := json.Unmarshal([]byte(`{"on":true,"localNetworks":true,"keep":true,"trial":4}`), &request); err != nil || !request.Keep || !request.LocalNetworks || request.KeepWithinSeconds != 0 || request.Trial != 4 {
		t.Fatalf("keep = %+v, %v", request, err)
	}
	for _, raw := range []string{
		`{"on":true,"keepWithinSeconds":0}`,
		`{"on":true,"keepWithinSeconds":61}`,
		`{"on":true,"keepWithinSeconds":-1}`,
		`{"on":true,"keep":true,"keepWithinSeconds":15}`,
	} {
		var bad trafficBlockRequest
		if err := json.Unmarshal([]byte(raw), &bad); !errors.Is(err, errTrafficBlockKeepWindow) {
			t.Fatalf("%s: %v", raw, err)
		}
	}
	if !trafficBlockSupported {
		return
	}
	for _, raw := range []string{`{"on":true,"keepWithinSeconds":0}`, `{"on":true,"keepWithinSeconds":61}`} {
		if got := SetTrafficBlock(raw); got != trafficBlockBadRequest {
			t.Fatalf("SetTrafficBlock(%s) = %d, want %d", raw, got, trafficBlockBadRequest)
		}
	}
	if got := trafficBlockResult(errTrafficBlockNoKeep); got != trafficBlockBadRequest {
		t.Fatalf("keep without a wait = %d", got)
	}
	if got := trafficBlockResult(errTrafficBlockTrial); got != trafficBlockBadRequest {
		t.Fatalf("keep for another trial = %d", got)
	}
}

func TestTrafficBlockRefreshIsOneDecision(t *testing.T) {
	if write, forget, failed := planTrafficBlockRefresh(false, false, true); write || !forget || failed {
		t.Fatal("an absent block was written")
	}
	if write, forget, failed := planTrafficBlockRefresh(true, true, true); write || forget || failed {
		t.Fatal("an unchanged block was written")
	}
	if write, forget, failed := planTrafficBlockRefresh(true, false, true); !write || forget || failed {
		t.Fatal("a changed block was not written in the same step")
	}
	if write, forget, failed := planTrafficBlockRefresh(true, false, false); write || forget || !failed {
		t.Fatal("a permit that cannot be named was written")
	}
	if write, forget, failed := planTrafficBlockRefresh(false, false, false); write || !forget || failed {
		t.Fatal("an absent block failed instead of being forgotten")
	}
}

func TestTrafficBlockKeepIsKept(t *testing.T) {
	now := time.Unix(1_000, 0)
	armed, err := changeTrafficBlock(trafficBlockView{}, trafficBlockRequest{On: true, LocalNetworks: true, KeepWithinSeconds: 15}, now)
	if err != nil {
		t.Fatal(err)
	}
	if !armed.View.Deadline.IsZero() {
		t.Fatal("the deadline started before the change was committed")
	}
	armed = armed.at(now.Add(4 * time.Second))
	if !armed.View.Deadline.Equal(now.Add(19*time.Second)) || armed.Event.Trial == 0 || armed.Event.AwaitingKeep != 15 {
		t.Fatalf("committed = %+v", armed)
	}
	if !armed.View.On || !armed.View.Record.Awaiting || armed.View.Record.RevertOn || armed.Arm != 15*time.Second {
		t.Fatalf("armed = %+v", armed)
	}
	keep := trafficBlockRequest{On: true, LocalNetworks: true, Keep: true, Trial: armed.View.Trial}
	kept, err := changeTrafficBlock(armed.View, keep, now.Add(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if !kept.View.On || kept.View.Record.Awaiting || kept.Event.NotKept || kept.Event.AwaitingKeep != 0 || kept.Arm != 0 {
		t.Fatalf("kept = %+v", kept)
	}
	if _, err := changeTrafficBlock(kept.View, keep, now.Add(6*time.Second)); !errors.Is(err, errTrafficBlockNoKeep) {
		t.Fatalf("second keep: %v", err)
	}
	if _, err := changeTrafficBlock(armed.View, trafficBlockRequest{On: true, Keep: true}, now.Add(5*time.Second)); !errors.Is(err, errTrafficBlockTrial) {
		t.Fatalf("keep with no trial: %v", err)
	}
	if _, err := changeTrafficBlock(armed.View, trafficBlockRequest{On: true, Keep: true, Trial: armed.View.Trial + 1}, now.Add(5*time.Second)); !errors.Is(err, errTrafficBlockTrial) {
		t.Fatalf("keep for another trial: %v", err)
	}
	if _, err := changeTrafficBlock(armed.View, keep, armed.View.Deadline); !errors.Is(err, errTrafficBlockNoKeep) {
		t.Fatalf("keep at the deadline: %v", err)
	}
}

func TestTrafficBlockKeepExpires(t *testing.T) {
	now := time.Unix(1_000, 0)
	armed, err := changeTrafficBlock(trafficBlockView{}, trafficBlockRequest{On: true, KeepWithinSeconds: 15}, now)
	if err != nil {
		t.Fatal(err)
	}
	armed = armed.at(now)
	if _, ok := expireTrafficBlock(armed.View, now.Add(14*time.Second)); ok {
		t.Fatal("expired inside the window")
	}
	got, ok := expireTrafficBlock(armed.View, armed.View.Deadline)
	if !ok || got.View.On || got.View.Record.Awaiting || !got.Event.NotKept || !got.Once || got.Kind != trafficBlockDelete {
		t.Fatalf("expire = %+v, %t", got, ok)
	}
}

func TestTrafficBlockKeepReplacedKeepsTheFirstRevert(t *testing.T) {
	now := time.Unix(1_000, 0)
	on, err := changeTrafficBlock(trafficBlockView{Known: true, On: true, Local: true, Record: trafficBlockRecord{Present: true, Choice: true, Local: true}}, trafficBlockRequest{On: false}, now)
	if err != nil {
		t.Fatal(err)
	}
	first, err := changeTrafficBlock(on.View, trafficBlockRequest{On: true, LocalNetworks: true, KeepWithinSeconds: 15}, now)
	if err != nil {
		t.Fatal(err)
	}
	first = first.at(now)
	if first.View.Record.RevertOn || first.View.Record.RevertLocal || first.View.Trial == 0 {
		t.Fatalf("first revert = %+v", first.View.Record)
	}
	second, err := changeTrafficBlock(first.View, trafficBlockRequest{On: true, LocalNetworks: false, KeepWithinSeconds: 10}, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if second.View.Trial == first.View.Trial {
		t.Fatal("a replacement kept the first trial")
	}
	if _, err := changeTrafficBlock(second.at(now.Add(time.Second)).View, trafficBlockRequest{On: true, Keep: true, Trial: first.View.Trial}, now.Add(2*time.Second)); !errors.Is(err, errTrafficBlockTrial) {
		t.Fatalf("the first trial confirmed the replacement: %v", err)
	}
	second = second.at(now.Add(time.Second))
	if second.View.Record.RevertOn || second.View.Record.RevertLocal || second.View.Local || second.Event.AwaitingKeep != 10 {
		t.Fatalf("replaced = %+v", second)
	}
	if !second.View.Deadline.Equal(now.Add(time.Second + 10*time.Second)) {
		t.Fatalf("deadline = %s", second.View.Deadline)
	}
	got, ok := expireTrafficBlock(second.View, second.View.Deadline)
	if !ok || got.View.On || !got.Event.NotKept {
		t.Fatalf("expire after replace = %+v, %t", got, ok)
	}
}

func TestTrafficBlockTurnOffDoesNotWait(t *testing.T) {
	now := time.Unix(1_000, 0)
	armed, err := changeTrafficBlock(trafficBlockView{}, trafficBlockRequest{On: true, LocalNetworks: true, KeepWithinSeconds: 15}, now)
	if err != nil {
		t.Fatal(err)
	}
	armed = armed.at(now)
	off, err := changeTrafficBlock(armed.View, trafficBlockRequest{On: false, LocalNetworks: true, Keep: true, Trial: armed.View.Trial, KeepWithinSeconds: 15}, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if off.View.On || off.View.Record.Awaiting || off.Event.NotKept || off.Event.LocalNetworks != true || off.Kind != trafficBlockDelete || off.Arm != 0 {
		t.Fatalf("turn off = %+v", off)
	}
}

func TestTrafficBlockAlreadyOnDoesNotWait(t *testing.T) {
	now := time.Unix(1_000, 0)
	view := trafficBlockView{Known: true, On: true, Local: false, Record: trafficBlockRecord{Present: true, Choice: true}}
	got, err := changeTrafficBlock(view, trafficBlockRequest{On: true, LocalNetworks: true, KeepWithinSeconds: 15}, now)
	if err != nil {
		t.Fatal(err)
	}
	if !got.View.On || got.View.Record.Awaiting || got.Event.AwaitingKeep != 0 || !got.View.Local || got.Arm != 0 {
		t.Fatalf("already on = %+v", got)
	}
}

func TestTrafficBlockRestartRestoresAndReportsOnce(t *testing.T) {
	now := time.Unix(1_000, 0)
	armed, err := changeTrafficBlock(trafficBlockView{}, trafficBlockRequest{On: true, LocalNetworks: true, KeepWithinSeconds: 15}, now)
	if err != nil {
		t.Fatal(err)
	}
	armed = armed.at(now)
	choice := decodeTrafficBlockChoice(armed.View.Record.choiceData())
	if !choice.Present || !choice.Choice || !choice.Local || choice.Awaiting || choice.NotKept || choice.Tombstone || choice.Trial != 0 {
		t.Fatalf("choice provider = %+v", choice)
	}
	stored := decodeTrafficBlockKeep(armed.View.Record.keepData())
	if !stored.Awaiting || !stored.Choice || !stored.Local || stored.RevertOn || stored.Trial == 0 || stored.Trial != armed.View.Trial {
		t.Fatalf("keep provider = %+v", stored)
	}
	if missing := decodeTrafficBlockKeep(nil); missing.Present || missing.Awaiting || missing.NotKept || missing.Tombstone {
		t.Fatalf("missing keep = %+v", missing)
	}
	view, change, ok := settleAwaitingTrafficBlock(combineTrafficBlockRecords(choice, stored))
	if !ok || view.On || !view.Record.Tombstone || !view.Record.NotKept || change.Event.NotKept || change.Kind != trafficBlockTombstone {
		t.Fatalf("settle off = %+v, %+v, %t", view, change, ok)
	}
	if again := decodeTrafficBlockKeep(view.Record.keepData()); !again.Tombstone || !again.NotKept || again.Choice || again.Awaiting {
		t.Fatalf("tombstone = %+v", again)
	}
	if view.Record.choiceData() != nil {
		t.Fatal("a tombstone left the choice provider")
	}
	first, ok := deliverTrafficBlockNotKept(view)
	if !ok || !first.View.Record.NotKept || !first.Event.NotKept || first.Event.On || first.Kind != trafficBlockLeave {
		t.Fatalf("first ask = %+v, %t", first, ok)
	}
	if again, ok := deliverTrafficBlockNotKept(first.View); !ok || !again.Event.NotKept {
		t.Fatal("a replay nobody received cleared notKept")
	}
	cleared, ok := acknowledgeTrafficBlockNotKept(first.View)
	if !ok || cleared.View.Record.Present || cleared.View.Record.NotKept || cleared.Kind != trafficBlockDelete {
		t.Fatalf("acknowledge = %+v, %t", cleared, ok)
	}
	if _, ok := deliverTrafficBlockNotKept(cleared.View); ok {
		t.Fatal("notKept was reported after a client was sent it")
	}

	keptOn := trafficBlockRecord{Present: true, Choice: true, Local: true, Awaiting: true, RevertOn: true, RevertLocal: true, Trial: 9}
	keptChoice := decodeTrafficBlockChoice(keptOn.choiceData())
	keptKeep := decodeTrafficBlockKeep(keptOn.keepData())
	if keptChoice.Awaiting || keptChoice.NotKept || !keptChoice.Local || !keptKeep.Awaiting || !keptKeep.RevertOn || !keptKeep.RevertLocal || keptKeep.Trial != 9 {
		t.Fatalf("kept choice %+v keep %+v", keptChoice, keptKeep)
	}
	restored, change, ok := settleAwaitingTrafficBlock(combineTrafficBlockRecords(keptChoice, keptKeep))
	if !ok || !restored.On || !restored.Local || !restored.Record.NotKept || restored.Record.Awaiting || change.Kind != trafficBlockInstall {
		t.Fatalf("settle on = %+v, %+v, %t", restored, change, ok)
	}
	asked, ok := deliverTrafficBlockNotKept(restored)
	if !ok || !asked.Event.NotKept || !asked.Event.On || !asked.View.On || !asked.View.Record.NotKept {
		t.Fatalf("ask after restore on = %+v, %t", asked, ok)
	}
	acked, ok := acknowledgeTrafficBlockNotKept(asked.View)
	if !ok || !acked.View.On || acked.View.Record.NotKept || acked.Kind != trafficBlockInstall {
		t.Fatalf("acknowledge after restore on = %+v, %t", acked, ok)
	}
	if acked.View.Record.keepData() != nil || acked.View.Record.choiceData() == nil {
		t.Fatal("clearing the mark left the keep record or dropped the choice")
	}
	if _, ok := deliverTrafficBlockNotKept(acked.View); ok {
		t.Fatal("a restored block reported notKept after it was sent")
	}
	held := trafficBlockView{Known: true, Record: trafficBlockRecord{Present: true, Choice: true, Local: true, NotKept: true}}
	left, ok := deliverTrafficBlockNotKept(held)
	if !ok || left.Kind != trafficBlockLeave || left.Event.On || !left.Event.NotKept || !left.View.Record.NotKept {
		t.Fatalf("uninstalled choice = %+v, %t", left, ok)
	}
	stamped, ok := acknowledgeTrafficBlockNotKept(left.View)
	if !ok || stamped.Kind != trafficBlockStamp || stamped.View.Record.NotKept || !stamped.View.Record.Choice {
		t.Fatalf("stamp = %+v, %t", stamped, ok)
	}
	if stamped.View.Record.keepData() != nil || stamped.View.Record.choiceData() == nil {
		t.Fatal("a stamp left the keep record or dropped the choice")
	}
}

func TestTrafficBlockLegacyProviderDataHasNoWait(t *testing.T) {
	for _, data := range [][]byte{nil, {0}, {1}} {
		rec := decodeTrafficBlockChoice(data)
		if !rec.Present || !rec.Choice || rec.Awaiting || rec.NotKept || rec.Tombstone {
			t.Fatalf("%v = %+v", data, rec)
		}
		if rec.Local != (len(data) == 1 && data[0] == 1) {
			t.Fatalf("%v local = %t", data, rec.Local)
		}
		if _, _, ok := settleAwaitingTrafficBlock(rec); ok {
			t.Fatalf("%v settled", data)
		}
		if got := rec.choiceData(); len(data) == 0 && len(got) != 1 || len(data) == 1 && (len(got) != 1 || got[0] != data[0]) {
			t.Fatalf("%v encoded %v", data, got)
		}
	}
	flagged := []byte{1, trafficBlockFlagAwaiting | trafficBlockFlagNotKept | trafficBlockFlagTombstone}
	rec := decodeTrafficBlockChoice(flagged)
	if !rec.Present || !rec.Choice || !rec.Local || rec.Awaiting || rec.NotKept || rec.Tombstone {
		t.Fatalf("choice with old flags = %+v", rec)
	}
	if got := rec.choiceData(); len(got) != 1 || got[0] != 1 {
		t.Fatalf("choice data = %v", got)
	}
	if _, _, ok := settleAwaitingTrafficBlock(rec); ok {
		t.Fatal("old flags on the choice provider settled")
	}
}

func TestTrafficBlockKeepEventNames(t *testing.T) {
	waiting, err := json.Marshal(trafficBlockEvent{On: true, LocalNetworks: false, AwaitingKeep: 15})
	if err != nil {
		t.Fatal(err)
	}
	if string(waiting) != `{"on":true,"localNetworks":false,"awaitingKeep":15}` {
		t.Fatalf("waiting = %s", waiting)
	}
	named, err := json.Marshal(trafficBlockEvent{On: true, LocalNetworks: false, AwaitingKeep: 15, Trial: 3})
	if err != nil {
		t.Fatal(err)
	}
	if string(named) != `{"on":true,"localNetworks":false,"awaitingKeep":15,"trial":3}` {
		t.Fatalf("named = %s", named)
	}
	missed, err := json.Marshal(trafficBlockEvent{NotKept: true})
	if err != nil {
		t.Fatal(err)
	}
	if string(missed) != `{"on":false,"localNetworks":false,"notKept":true}` {
		t.Fatalf("missed = %s", missed)
	}
	plain, err := json.Marshal(trafficBlockEvent{On: true, LocalNetworks: true})
	if err != nil {
		t.Fatal(err)
	}
	if string(plain) != `{"on":true,"localNetworks":true}` {
		t.Fatalf("plain = %s", plain)
	}
}
