// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package run

import (
	"context"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/conn3xorg/conn3x-ui/internal/store"
)

// twoStepRun starts a plan whose fake conn3x is mode, on a runner of its
// own that stops with ctx, and waits until the plan is running.
func twoStepRun(t *testing.T, ctx context.Context, mode string) (*Runner, *store.Store, int64) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "ui.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	pid, err := st.CreateProject(context.Background(), store.Project{Name: "web", GitURL: testGitRepo(t), GitRef: "main", Path: ".", Conn3xPath: exe, Env: "CONN3X_FAKE=" + mode})
	if err != nil {
		t.Fatal(err)
	}
	p, err := st.Project(context.Background(), pid)
	if err != nil {
		t.Fatal(err)
	}
	r := mustNew(t, ctx, st, t.TempDir())
	r.Log = log.New(io.Discard, "", 0)
	t.Cleanup(r.Wait)
	uid, err := st.CreateUser(context.Background(), "alice", "password123")
	if err != nil {
		t.Fatal(err)
	}
	id, err := r.StartPlan(context.Background(), p, uid, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	waitForSecondVersion(t, st, r, id)
	return r, st, id
}

// waitForLine waits for a line of run id's log holding want.
func waitForLine(t *testing.T, st *store.Store, id int64, want string) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if strings.Contains(runLog(t, st, id), want) {
			return
		}
	}
	t.Fatalf("run %d never logged %q:\n%s", id, want, runLog(t, st, id))
}

func runLog(t *testing.T, st *store.Store, id int64) string {
	t.Helper()
	lines, _, err := st.Events(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, l := range lines {
		b.Write(l)
		b.WriteByte('\n')
	}
	return b.String()
}

func wantStatus(t *testing.T, st *store.Store, id int64, want string) string {
	t.Helper()
	rn, err := st.Run(context.Background(), id)
	log := runLog(t, st, id)
	if err != nil || rn.Status != want {
		t.Fatalf("run status %q, err %v, want %q:\n%s", rn.Status, err, want, log)
	}
	return log
}

// Cancel sends one interrupt and lets the running step finish, past the
// 30 s conn3x-exec would have given it; it isn't killed.
func TestCancelLetsStepsFinish(t *testing.T) {
	if testing.Short() {
		t.Skip("waits 32 s for the fake's step to finish")
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	r, st, id := twoStepRun(t, ctx, "plan_finishing")
	start := time.Now()
	if err := r.Cancel(id, false); err != nil {
		t.Fatal(err)
	}
	waitForLine(t, st, id, "first interrupt")
	if cancelled, now, err := r.Stopping(ctx, id); !cancelled || now || err != nil {
		t.Errorf("stopping: %v %v %v", cancelled, now, err)
	}
	r.Wait()
	if d := time.Since(start); d < 30*time.Second {
		t.Errorf("ended after %v, before the step finished", d)
	}
	log := wantStatus(t, st, id, store.StatusCancelled)
	if !strings.Contains(log, "running steps finished, state saved") || strings.Contains(log, "second interrupt") {
		t.Errorf("the step didn't finish, or got a second interrupt:\n%s", log)
	}
	if !strings.Contains(log, "Cancel: no new step starts") {
		t.Errorf("no note of the cancel:\n%s", log)
	}
}

// Stop now sends the second interrupt, which ends the run at once.
func TestStopNowInterruptsAgain(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	r, st, id := twoStepRun(t, ctx, "plan_finishing")
	if err := r.Cancel(id, false); err != nil {
		t.Fatal(err)
	}
	waitForLine(t, st, id, "first interrupt")
	start := time.Now()
	if err := r.Cancel(id, true); err != nil {
		t.Fatal(err)
	}
	if err := r.Cancel(id, true); err != nil { // twice is once
		t.Fatal(err)
	}
	r.Wait()
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("Stop now took %v", d)
	}
	log := wantStatus(t, st, id, store.StatusCancelled)
	if !strings.Contains(log, "second interrupt: running steps killed") || strings.Count(log, "Stop now: Conn3x kills") != 1 {
		t.Errorf("no second interrupt, or noted twice:\n%s", log)
	}
	if err := r.Cancel(id, true); err != store.ErrNotFound {
		t.Errorf("Stop now of a finished run: %v", err)
	}
}

// A conn3x deaf to both interrupts is still killed, cancelGrace after
// Cancel, with or without Stop now.
func TestCancelKillsAfterGrace(t *testing.T) {
	old := cancelGrace
	cancelGrace = 2 * time.Second
	t.Cleanup(func() { cancelGrace = old })
	for _, now := range []bool{false, true} {
		ctx, stop := context.WithCancel(context.Background())
		r, st, id := twoStepRun(t, ctx, "plan_deaf")
		start := time.Now()
		if err := r.Cancel(id, now); err != nil {
			t.Fatal(err)
		}
		r.Wait()
		if d := time.Since(start); d < cancelGrace || d > 20*time.Second {
			t.Errorf("now %v: killed after %v, want about %v", now, d, cancelGrace)
		}
		wantStatus(t, st, id, store.StatusCancelled)
		stop()
	}
}

// The UI shutting down sends both interrupts, rather than wait for the
// running steps.
func TestShutdownStopsNow(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	r, st, id := twoStepRun(t, ctx, "plan_finishing")
	start := time.Now()
	stop()
	r.Wait()
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("shutdown took %v", d)
	}
	log := wantStatus(t, st, id, store.StatusFailed)
	if !strings.Contains(log, "second interrupt: running steps killed") || !strings.Contains(log, "The UI is shutting down") {
		t.Errorf("shutdown didn't stop now:\n%s", log)
	}
}
