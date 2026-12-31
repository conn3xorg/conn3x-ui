// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package run

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/conn3xorg/conn3x-ui/internal/store"
)

func TestUnattended(t *testing.T) {
	plan := func(changes string) planJSON {
		var pl planJSON
		if err := json.Unmarshal([]byte(`{"resource_changes":[`+changes+`],"resource_drift":[{"address":"a"}]}`), &pl); err != nil {
			t.Fatal(err)
		}
		return pl
	}
	ch := func(addr string, actions ...string) string {
		b, _ := json.Marshal(map[string]any{"address": addr, "change": map[string]any{"actions": actions}})
		return string(b)
	}
	for _, c := range []struct {
		name, changes, mode string
		max, n              int
		why                 string
	}{
		{"puts back drift", ch("a", "update") + "," + ch("b", "no-op"), store.ModeCorrect, 0, 1, ""},
		{"updates something that didn't drift", ch("b", "update"), store.ModeCorrect, 0, 1, "which didn't drift"},
		{"creates, when correcting", ch("a", "update") + "," + ch("c", "create"), store.ModeCorrect, 0, 2, "only updates in place"},
		{"creates, when converging", ch("a", "update") + "," + ch("c", "create"), store.ModeConverge, 0, 2, ""},
		{"deletes", ch("a", "delete"), store.ModeConverge, 0, 1, "would delete a"},
		{"replaces", ch("a", "delete", "create"), store.ModeConverge, 0, 1, "would replace a"},
		{"over the cap", ch("a", "update") + "," + ch("c", "create") + "," + ch("d", "create"), store.ModeConverge, 2, 3, "3 changes, more than the 2"},
		{"at the cap", ch("a", "update") + "," + ch("c", "create"), store.ModeConverge, 2, 2, ""},
		{"nothing to do", ch("a", "no-op") + "," + ch("e", "read"), store.ModeCorrect, 0, 0, ""},
	} {
		n, why := unattended(plan(c.changes), c.mode, c.max, false)
		if n != c.n || (c.why == "") != (why == "") || !strings.Contains(why, c.why) {
			t.Errorf("%s: %d changes, %q", c.name, n, why)
		}
	}
}

// fixture reads testdata/name.json, conn3x show -json of a plan made by the
// v0.48.1 release against a Rocky Linux 10 container, with a command
// handler h that the file steps s2 and items notify.
func fixture(t *testing.T, name string) planJSON {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var pl planJSON
	if err := json.Unmarshal(b, &pl); err != nil {
		t.Fatal(err)
	}
	return pl
}

// A plan in which a handler will or may run waits for a person, unless a
// site admin let the project's schedule run handlers. A handler update
// that only records something runs nothing, so it never holds a plan.
func TestUnattendedHandlers(t *testing.T) {
	const h = `conn3x_command_action.app__h["box"]`
	// handlerOnly is pl with only the handler's change, which in the
	// bookkeeping plan sits beside a forgotten item's delete.
	handlerOnly := func(pl planJSON) planJSON {
		pl.ResourceChanges = slices.DeleteFunc(pl.ResourceChanges, func(rc resourceChange) bool {
			return rc.Address != h
		})
		if len(pl.ResourceChanges) != 1 {
			t.Fatalf("no handler change in %+v", pl.ResourceChanges)
		}
		return pl
	}
	for _, c := range []struct {
		name        string
		pl          planJSON
		mode        string
		runHandlers bool
		why         string
	}{
		// runs = false -> true: a run a failed apply left.
		{"will run", fixture(t, "handler-will-run"), store.ModeConverge, false, "handler " + h + " would run"},
		{"will run, correcting", fixture(t, "handler-will-run"), store.ModeCorrect, false, "would run"},
		// runs = false -> (known after apply): notifier s2 changes.
		{"may run", fixture(t, "handler-may-run"), store.ModeConverge, false, "handler " + h + " may run"},
		{"may run, correcting", fixture(t, "handler-may-run"), store.ModeCorrect, false, "may run"},
		// No runs change: forgetting an item only records it.
		{"bookkeeping", handlerOnly(fixture(t, "handler-bookkeeping")), store.ModeConverge, false, ""},
		{"bookkeeping, correcting", handlerOnly(fixture(t, "handler-bookkeeping")), store.ModeCorrect, false, ""},
		// The forgotten item itself plans a delete, which holds as ever.
		{"bookkeeping beside a delete", fixture(t, "handler-bookkeeping"), store.ModeConverge, false, `would delete conn3x_file.app__items["box/y"]`},
		// Opted in, handler runs go ahead.
		{"will run, opted in", fixture(t, "handler-will-run"), store.ModeConverge, true, ""},
		{"may run, opted in", fixture(t, "handler-may-run"), store.ModeConverge, true, ""},
		{"will run, opted in, correcting", fixture(t, "handler-will-run"), store.ModeCorrect, true, ""},
		// Opting in doesn't let correct apply a change to s2, which
		// didn't drift; the handler in resource_drift doesn't count.
		{"may run, opted in, correcting", fixture(t, "handler-may-run"), store.ModeCorrect, true, `conn3x_file.app__s2["box"], which didn't drift`},
	} {
		_, why := unattended(c.pl, c.mode, 0, c.runHandlers)
		if (c.why == "") != (why == "") || !strings.Contains(why, c.why) {
			t.Errorf("%s: %q, want %q", c.name, why, c.why)
		}
	}
}

// A handler that ran in the last apply shows in a refresh-only plan's
// resource_drift (conn3x#1596), and alone isn't drift.
func TestOnlyHandlersDrifted(t *testing.T) {
	if !onlyHandlersDrifted(fixture(t, "drift-handler-ran")) {
		t.Error("a handler that ran counts as drift")
	}
	if onlyHandlersDrifted(fixture(t, "drift-handler-and-file")) {
		t.Error("a file edited by hand beside a handler that ran isn't drift")
	}
	pl := fixture(t, "drift-handler-ran")
	if err := json.Unmarshal([]byte(`{"output_changes":{"ip":{"actions":["update"]}}}`), &pl); err != nil {
		t.Fatal(err)
	}
	if onlyHandlersDrifted(pl) {
		t.Error("a changed output beside a handler that ran isn't drift")
	}
	if onlyHandlersDrifted(planJSON{}) {
		t.Error("a plan with no drift said only handlers drifted")
	}
}

// A splay holds a due check back by a deterministic delay derived from the
// project ID and scheduled slot, so every instance agrees on when it starts.
func TestSplay(t *testing.T) {
	slot := time.Date(2026, 11, 17, 3, 0, 0, 0, time.UTC)
	if !splay(store.Project{ID: 1}, slot, slot) {
		t.Error("no splay held a check back")
	}
	p := store.Project{ID: 2, SplayMinutes: 30}
	d := splayDelay(p.ID, slot, p.SplayMinutes)
	if d < 0 || d >= 30*time.Minute {
		t.Fatalf("delay %v out of range", d)
	}
	// Deterministic across calls and independent of timezone representation.
	if got := splayDelay(p.ID, slot.In(time.FixedZone("UTC+5", 5*3600)), p.SplayMinutes); got != d {
		t.Errorf("delay shifted with timezone: got %v, want %v", got, d)
	}
	// Different projects on the same slot spread out.
	if other := splayDelay(3, slot, p.SplayMinutes); other == d {
		t.Errorf("different projects got identical delay %v on the same slot", d)
	}
	// Next slot picks a fresh delay.
	if next := splayDelay(p.ID, slot.Add(24*time.Hour), p.SplayMinutes); next == d {
		t.Errorf("consecutive slots got identical delay %v", d)
	}
	at := slot.Add(d)
	if d > 0 && splay(p, slot, at.Add(-time.Second)) {
		t.Error("started before its delay")
	}
	if !splay(p, slot, at) {
		t.Error("didn't start once its delay passed")
	}
	if !splay(p, slot, at.Add(time.Minute)) {
		t.Error("didn't start after its delay passed")
	}
}
