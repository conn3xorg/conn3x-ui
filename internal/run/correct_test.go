// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package run

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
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
	if nextTick := at.Add(time.Minute); nextTick.Before(slot.Add(30*time.Minute)) && !splay(p, slot, nextTick) {
		t.Error("didn't start after its delay passed")
	}
}

func TestSplayCatchUpAfterDowntime(t *testing.T) {
	slot := time.Date(2026, 11, 17, 3, 0, 0, 0, time.UTC)
	recoverAt := time.Date(2026, 11, 17, 3, 35, 0, 0, time.UTC)
	const minutes = 30
	window := minutes * time.Minute
	anchor := slot.Add(window) // 03:30

	future := 0
	seen := make(map[time.Time]bool)
	for id := int64(1); id <= 50; id++ {
		p := store.Project{ID: id, SplayMinutes: minutes}
		start := splayStart(p.ID, slot, recoverAt, p.SplayMinutes)
		if start.Before(anchor) || !start.Before(anchor.Add(window)) {
			t.Fatalf("project %d: start %v outside recovery window [%v, %v)", id, start, anchor, anchor.Add(window))
		}
		seen[start] = true
		if !splay(p, slot, recoverAt) {
			future++
			if !start.After(recoverAt) {
				t.Errorf("project %d: not due at %v but start %v is not in the future", id, recoverAt, start)
			}
		}
	}
	if future == 0 {
		t.Fatal("all 50 projects started immediately on recovery instead of spreading across a fresh window")
	}
	if len(seen) < 25 {
		t.Errorf("expected well-distributed start times across 50 projects, got only %d distinct", len(seen))
	}
}

func TestSplayDeterminismAndConsistency(t *testing.T) {
	slot := time.Date(2026, 11, 17, 3, 0, 0, 0, time.UTC)
	now := time.Date(2026, 11, 17, 3, 35, 0, 0, time.UTC)
	p := store.Project{ID: 42, SplayMinutes: 30}

	want := splayStart(p.ID, slot, now, p.SplayMinutes)
	for range 10 {
		if got := splayStart(p.ID, slot, now, p.SplayMinutes); !got.Equal(want) {
			t.Fatalf("repeated calculation changed start time: got %v, want %v", got, want)
		}
	}
	// Two independent evaluations (e.g. after a restart or leader change)
	// agree on the start time and readiness because no per-instance state is used.
	anchor := slot.Add(time.Duration(p.SplayMinutes) * time.Minute)
	if want.After(anchor) && splay(p, slot, want.Add(-time.Second)) {
		t.Error("project started before its computed start time")
	}
	if !splay(p, slot, want) {
		t.Error("project did not start at its computed start time")
	}
}

func TestSplayAnchorBoundaries(t *testing.T) {
	slot := time.Date(2026, 11, 17, 3, 0, 0, 0, time.UTC)
	const minutes = 30
	window := minutes * time.Minute
	id := int64(7)

	// Zero or negative splay minutes are safe and return slot immediately.
	if got := splayStart(id, slot, slot.Add(45*time.Minute), 0); !got.Equal(slot) {
		t.Errorf("zero splay: got %v, want %v", got, slot)
	}
	if got := splayStart(id, slot, slot.Add(45*time.Minute), -10); !got.Equal(slot) {
		t.Errorf("negative splay: got %v, want %v", got, slot)
	}
	if !splay(store.Project{ID: id, SplayMinutes: -5}, slot, slot) {
		t.Error("negative splay held a check back")
	}

	// Just before the slot: anchored at slot.
	beforeStart := splayStart(id, slot, slot.Add(-time.Second), minutes)
	atSlotStart := splayStart(id, slot, slot, minutes)
	if !beforeStart.Equal(atSlotStart) {
		t.Errorf("before slot anchor mismatch: got %v, want %v", beforeStart, atSlotStart)
	}

	// Same anchor across [03:00, 03:30).
	endOfFirst := splayStart(id, slot, slot.Add(window-time.Nanosecond), minutes)
	if !endOfFirst.Equal(atSlotStart) {
		t.Errorf("start shifted within first window: got %v, want %v", endOfFirst, atSlotStart)
	}

	// Exact boundary at 03:30 transitions to the next window [03:30, 04:00).
	nextAnchor := slot.Add(window)
	nextStart := splayStart(id, slot, nextAnchor, minutes)
	if nextStart.Before(nextAnchor) || !nextStart.Before(nextAnchor.Add(window)) {
		t.Errorf("next window start %v outside [%v, %v)", nextStart, nextAnchor, nextAnchor.Add(window))
	}
	if !splayStart(id, slot, nextAnchor.Add(window-time.Second), minutes).Equal(nextStart) {
		t.Errorf("start shifted within second window")
	}

	// Two windows later at 04:00 transitions to [04:00, 04:30).
	thirdAnchor := slot.Add(2 * window)
	thirdStart := splayStart(id, slot, thirdAnchor, minutes)
	if thirdStart.Before(thirdAnchor) || !thirdStart.Before(thirdAnchor.Add(window)) {
		t.Errorf("third window start %v outside [%v, %v)", thirdStart, thirdAnchor, thirdAnchor.Add(window))
	}
	// Timezone independence applies across anchor transitions.
	tzSlot := slot.In(time.FixedZone("UTC+5", 5*3600))
	tzNow := nextAnchor.In(time.FixedZone("UTC-4", -4*3600))
	if got := splayStart(id, tzSlot, tzNow, minutes); !got.Equal(nextStart) {
		t.Errorf("start shifted with timezone: got %v, want %v", got, nextStart)
	}
}

func TestTickSplayCatchUp(t *testing.T) {
	const (
		schedule = "0 3 * * *"
		minutes  = 30
		nProj    = 20
	)
	next, err := ParseSchedule(schedule)
	if err != nil {
		t.Fatal(err)
	}

	// runOnce opens a fresh store with nProj identical scheduled projects,
	// ticks a new Runner at recovery time (slot + 35m), and returns which
	// project IDs were started vs deferred.
	runOnce := func(t *testing.T) (started, deferred map[int64]bool) {
		t.Helper()
		ctx := context.Background()
		st, err := store.Open(filepath.Join(t.TempDir(), "ui.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })

		var projects []store.Project
		for i := range nProj {
			id, err := st.CreateProject(ctx, store.Project{
				Name:         "p" + string(rune('a'+i)),
				GitURL:       "https://example.com/repo.git",
				GitRef:       "main",
				Path:         ".",
				Schedule:     schedule,
				SplayMinutes: minutes,
			})
			if err != nil {
				t.Fatal(err)
			}
			p, err := st.Project(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			projects = append(projects, p)
		}

		// Compute the shared due slot from UpdatedAt and simulate recovery at +45m
		// (past the original 30m splay window, halfway into the next anchor window).
		base, err := time.Parse(time.RFC3339, projects[0].UpdatedAt)
		if err != nil {
			t.Fatal(err)
		}
		slot := next(base)
		recoverAt := slot.Add(45 * time.Minute)

		r := mustNew(t, ctx, st, t.TempDir())
		r.Log = log.New(io.Discard, "", 0)
		// Missing git binary makes started drift checks fail fast without network access.
		r.Git = filepath.Join(t.TempDir(), "git-must-not-run")
		t.Cleanup(r.Wait)

		r.Tick(ctx, recoverAt)
		r.Wait()

		started = make(map[int64]bool)
		deferred = make(map[int64]bool)
		for _, p := range projects {
			updatedAt, err := time.Parse(time.RFC3339, p.UpdatedAt)
			if err != nil {
				t.Fatal(err)
			}
			pSlot := next(updatedAt)
			start := splayStart(p.ID, pSlot, recoverAt, p.SplayMinutes)
			wantStart := !start.After(recoverAt)

			_, runErr := st.LastRun(ctx, p.ID, store.KindDrift)
			switch {
			case runErr == nil:
				started[p.ID] = true
				if !wantStart {
					t.Errorf("project %d started at %v, but anchor start is %v", p.ID, recoverAt, start)
				}
			case errors.Is(runErr, store.ErrNotFound):
				deferred[p.ID] = true
				if wantStart {
					t.Errorf("project %d deferred at %v, but anchor start is %v", p.ID, recoverAt, start)
				}
			default:
				t.Fatalf("LastRun(%d): %v", p.ID, runErr)
			}
		}
		return started, deferred
	}

	started1, deferred1 := runOnce(t)
	if len(started1) == 0 || len(deferred1) == 0 {
		t.Fatalf("expected both started and deferred projects on recovery, got %d started and %d deferred", len(started1), len(deferred1))
	}

	// An independent runner processing the same projects and slot makes the
	// exact same start/defer decisions.
	started2, deferred2 := runOnce(t)
	if len(started1) != len(started2) || len(deferred1) != len(deferred2) {
		t.Fatalf("independent runners differed: (%d,%d) vs (%d,%d)", len(started1), len(deferred1), len(started2), len(deferred2))
	}
	for id := range started1 {
		if !started2[id] {
			t.Errorf("project %d started on runner 1 but not runner 2", id)
		}
	}
}
