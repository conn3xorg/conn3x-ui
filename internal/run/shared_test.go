// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package run

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/conn3xorg/conn3x-ui/internal/store"
)

// sharedStore is a schema of its own in the PostgreSQL database
// CONN3X_UI_TEST_POSTGRES names, skipping the test without one.
func sharedStore(t *testing.T) *store.Store {
	t.Helper()
	dsn := os.Getenv("CONN3X_UI_TEST_POSTGRES")
	if dsn == "" {
		t.Skip("set CONN3X_UI_TEST_POSTGRES")
	}
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := "test_" + store.Token(8)
	if _, err := admin.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		admin.Exec("DROP SCHEMA " + schema + " CASCADE")
		admin.Close()
	})
	u, _ := url.Parse(dsn)
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	st, err := store.Open(u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func shortLeases(t *testing.T) {
	old := [4]time.Duration{runLease, scheduleLease, leaseWait, cancelPoll}
	runLease, scheduleLease, leaseWait, cancelPoll = 400*time.Millisecond, time.Hour, 20*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { runLease, scheduleLease, leaseWait, cancelPoll = old[0], old[1], old[2], old[3] })
}

// Two instances on one database: a project runs on one at a time, one
// starts scheduled checks, and a lease another takes stops the run.
func TestProjectLease(t *testing.T) {
	st := sharedStore(t)
	shortLeases(t)
	ctx := context.Background()
	a, b := New(ctx, st, t.TempDir()), New(ctx, st, t.TempDir())

	releaseA, err := a.hold(ctx, 1, 7, func(error) { t.Error("a's lease was lost") })
	if err != nil {
		t.Fatal(err)
	}
	// Renewed past its length, so b still waits.
	waitCtx, cancel := context.WithTimeoutCause(ctx, runLease*2, ErrCancelled)
	_, err = b.hold(waitCtx, 2, 7, nil)
	cancel()
	if !errors.Is(err, ErrCancelled) {
		t.Fatalf("b ran project 7 while a had it: %v", err)
	}
	// Another project isn't held up.
	if releaseOther, err := b.hold(ctx, 3, 8, nil); err != nil {
		t.Fatal(err)
	} else {
		releaseOther()
	}
	releaseA()
	releaseB, err := b.hold(ctx, 2, 7, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	releaseB()

	// A lease somebody else takes cancels the run that had it.
	lost := make(chan error, 1)
	release, err := a.hold(ctx, 4, 7, func(err error) { lost <- err })
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	st.Release(ctx, projectLease(7), a.instance)
	if ok, err := st.Lease(ctx, projectLease(7), "thief", time.Hour); !ok || err != nil {
		t.Fatal(ok, err)
	}
	select {
	case err := <-lost:
		if !errors.Is(err, ErrLostLease) {
			t.Errorf("lost with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("the run kept going without its lease")
	}

	if !a.leader(ctx) || b.leader(ctx) || !a.leader(ctx) {
		t.Error("both instances, or neither, start scheduled checks")
	}
}

// A cancel asked for on one instance stops the run on another.
func TestCancelOnAnotherInstance(t *testing.T) {
	st := sharedStore(t)
	shortLeases(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	a, b := New(ctx, st, t.TempDir()), New(ctx, st, t.TempDir())
	pid, err := st.CreateProject(ctx, store.Project{Name: "web", GitURL: "https://example.com/r.git", GitRef: "main", Path: ".", Conn3xPath: "conn3x"})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := st.CreateRun(ctx, pid, store.KindPlan, 0)
	runCtx, cancel := context.WithCancelCause(ctx)
	a.mu.Lock()
	a.cancels[id] = cancel
	a.mu.Unlock()
	watched := make(chan struct{})
	go func() { a.watchCancels(ctx); close(watched) }()

	if err := b.Cancel(id); err != nil {
		t.Fatal(err)
	}
	select {
	case <-runCtx.Done():
		if context.Cause(runCtx) != ErrCancelled {
			t.Errorf("cancelled with %v", context.Cause(runCtx))
		}
	case <-time.After(5 * time.Second):
		t.Error("b's cancel never reached a")
	}
	stop()
	<-watched

	st.FinishRun(context.Background(), id, store.StatusCancelled, "")
	if err := b.Cancel(id); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("cancel of a finished run: %v", err)
	}
}
