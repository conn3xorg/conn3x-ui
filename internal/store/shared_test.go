// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// openShared is open on PostgreSQL, skipping the test on SQLite, which
// one instance has to itself.
func openShared(t *testing.T) *Store {
	t.Helper()
	if os.Getenv("CONN3X_UI_TEST_POSTGRES") == "" {
		t.Skip("set CONN3X_UI_TEST_POSTGRES")
	}
	return open(t)
}

func TestLeaseOnSQLite(t *testing.T) {
	s, err := Open(t.TempDir() + "/ui.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	// One instance: everybody has every lease.
	for _, holder := range []string{"a", "b"} {
		if ok, err := s.Lease(ctx, "schedule", holder, time.Minute); !ok || err != nil {
			t.Errorf("%s: %v %v", holder, ok, err)
		}
	}
	if s.Shared() || s.Release(ctx, "schedule", "a") != nil {
		t.Error("SQLite is shared, or a release failed")
	}
}

func TestLease(t *testing.T) {
	s := openShared(t)
	ctx := context.Background()
	lease := func(holder string, ttl time.Duration) bool {
		t.Helper()
		ok, err := s.Lease(ctx, "project 1", holder, ttl)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !lease("a", time.Hour) || lease("b", time.Hour) || !lease("a", 50*time.Millisecond) {
		t.Fatal("a takes and renews the lease, and b waits")
	}
	time.Sleep(100 * time.Millisecond)
	if !lease("b", time.Hour) || lease("a", time.Hour) {
		t.Fatal("once a's lease expired, b takes it, and a can't renew")
	}
	if err := s.Release(ctx, "project 1", "a"); err != nil || lease("a", time.Hour) {
		t.Fatal("a released b's lease")
	}
	if err := s.Release(ctx, "project 1", "b"); err != nil || !lease("a", time.Hour) {
		t.Fatal("b's release didn't free the lease")
	}
	if ok, err := s.Lease(ctx, "schedule", "b", time.Hour); !ok || err != nil {
		t.Fatalf("leases with other names are separate: %v %v", ok, err)
	}
}

func TestRequestCancel(t *testing.T) {
	s := openShared(t)
	ctx := context.Background()
	pid, err := s.CreateProject(ctx, Project{Name: "web", GitURL: "https://example.com/r.git", GitRef: "main", Path: ".", Conn3xPath: "conn3x"})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := s.CreateRun(ctx, pid, KindPlan, 0)
	for range 2 { // asking twice is still yes
		if ok, err := s.RequestCancel(ctx, id, false); !ok || err != nil {
			t.Fatalf("queued run: %v %v", ok, err)
		}
	}
	if reqs, err := s.CancelRequests(ctx); err != nil || len(reqs) != 1 || reqs[id] {
		t.Fatalf("requests %v %v", reqs, err)
	}
	if c, now, err := s.CancelRequested(ctx, id); !c || now || err != nil {
		t.Fatalf("requested: %v %v %v", c, now, err)
	}
	// Stop now sticks: a Cancel after it doesn't take it back.
	for _, now := range []bool{true, false} {
		if ok, err := s.RequestCancel(ctx, id, now); !ok || err != nil {
			t.Fatalf("stop now %v: %v %v", now, ok, err)
		}
	}
	if reqs, err := s.CancelRequests(ctx); err != nil || len(reqs) != 1 || !reqs[id] {
		t.Fatalf("requests after Stop now %v %v", reqs, err)
	}
	if c, now, err := s.CancelRequested(ctx, id); !c || !now || err != nil {
		t.Fatalf("requested after Stop now: %v %v %v", c, now, err)
	}
	if _, err := s.FinishRun(ctx, id, StatusCancelled, ""); err != nil {
		t.Fatal(err)
	}
	if ids, err := s.CancelRequests(ctx); err != nil || len(ids) != 0 {
		t.Errorf("a finished run's request stays: %v %v", ids, err)
	}
	if c, _, err := s.CancelRequested(ctx, id); c || err != nil {
		t.Errorf("a finished run is still requested: %v %v", c, err)
	}
	if ok, err := s.RequestCancel(ctx, id, false); ok || err != nil {
		t.Errorf("finished run: %v %v", ok, err)
	}
	if ok, err := s.RequestCancel(ctx, id+100, true); ok || err != nil {
		t.Errorf("no such run: %v %v", ok, err)
	}
}

func TestRunFiles(t *testing.T) {
	s := openShared(t)
	ctx := context.Background()
	pid, _ := s.CreateProject(ctx, Project{Name: "web", GitURL: "https://example.com/r.git", GitRef: "main", Path: ".", Conn3xPath: "conn3x"})
	plain, _ := s.CreateRun(ctx, pid, KindPlan, 0)
	sealed, _ := s.CreateRun(ctx, pid, KindPlan, 0)
	plan := []byte("a plan with the password hunter2 in it")

	if _, err := s.RunFile(ctx, plain, "plan.bin"); !errors.Is(err, ErrNotFound) {
		t.Errorf("no file: %v", err)
	}
	if err := s.SaveRunFile(ctx, plain, "plan.bin", plan); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{1}, 32)
	if err := s.SetKey(key); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveRunFile(ctx, sealed, "plan.bin", plan); err != nil {
		t.Fatal(err)
	}
	var raw []byte
	s.db.QueryRow("SELECT data FROM run_files WHERE run_id = ?", sealed).Scan(&raw)
	if len(raw) == 0 || bytes.Contains(raw, []byte("hunter2")) {
		t.Errorf("with a key, the plan is kept in the clear: %q", raw)
	}
	if b, err := s.RunFile(ctx, sealed, "plan.bin"); err != nil || !bytes.Equal(b, plan) {
		t.Errorf("sealed: %q %v", b, err)
	}
	// With a key, a plain one is refused: anyone who can write to the
	// database could have put it there.
	if _, err := s.RunFile(ctx, plain, "plan.bin"); !errors.Is(err, errPlainFile) {
		t.Errorf("plain with a key: %v", err)
	}
	if ok, err := s.HasRunFile(ctx, sealed, "plan.bin"); !ok || err != nil {
		t.Errorf("has: %v %v", ok, err)
	}
	if ok, _ := s.HasRunFile(ctx, sealed, "report.json"); ok {
		t.Error("has a report it never saved")
	}

	// A file sealed for one run doesn't open as another's.
	if _, err := s.db.Exec("INSERT INTO run_files VALUES (?, 'stolen', ?)", plain, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RunFile(ctx, plain, "stolen"); err == nil {
		t.Error("a sealed file moved to another row opens")
	}
	if _, err := s.db.Exec("DELETE FROM run_files WHERE name = 'stolen'"); err != nil {
		t.Fatal(err)
	}

	// Rotating the key re-seals the sealed one, seals the plain one, and
	// removes one that won't open rather than failing.
	if _, err := s.db.Exec("INSERT INTO run_files VALUES (?, 'damaged', ?)", plain, []byte{fileSealed, 1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RotateKey(ctx, bytes.Repeat([]byte{2}, 32)); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{plain, sealed} {
		if b, err := s.RunFile(ctx, id, "plan.bin"); err != nil || !bytes.Equal(b, plan) {
			t.Errorf("run %d after rotation: %q %v", id, b, err)
		}
	}
	if ok, _ := s.HasRunFile(ctx, plain, "damaged"); ok {
		t.Error("rotation kept a file that won't open")
	}
	if got := auditActions(t, s); !strings.Contains(got, "1 saved plans or reports that wouldn't open removed") {
		t.Errorf("audit: %s", got)
	}
	s.aead = nil
	if _, err := s.RunFile(ctx, plain, "plan.bin"); !errors.Is(err, ErrNoKey) {
		t.Errorf("no key: %v", err)
	}

	// Deleting the project deletes its runs' files.
	if err := s.DeleteProject(ctx, pid); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.HasRunFile(ctx, plain, "plan.bin"); ok {
		t.Error("a deleted project's plan stays")
	}
}

func TestSharedKey(t *testing.T) {
	s := openShared(t)
	ctx := context.Background()
	k1, err := s.SharedKey(ctx, "sign-in")
	if err != nil || len(k1) != 32 {
		t.Fatalf("%x %v", k1, err)
	}
	k2, err := s.SharedKey(ctx, "sign-in")
	if err != nil || !bytes.Equal(k1, k2) {
		t.Errorf("asked again: %x %v", k2, err)
	}
	if k3, _ := s.SharedKey(ctx, "other"); bytes.Equal(k1, k3) {
		t.Error("two names share a key")
	}
}

// auditActions is the audit log's details, one line each.
func auditActions(t *testing.T, s *Store) string {
	t.Helper()
	rows, err := s.db.Query("SELECT action || ': ' || detail FROM audit ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var l string
		rows.Scan(&l)
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

// A scheduled check waits for the last one, however many instances start
// it at once; a check somebody starts still queues behind it.
func TestCreateScheduledDrift(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	pid, err := s.CreateProject(ctx, Project{Name: "web", GitURL: "https://example.com/r.git", GitRef: "main", Path: ".", Conn3xPath: "conn3x"})
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.CreateScheduledDrift(ctx, pid)
	if err != nil {
		t.Fatal(err)
	}
	if rn, _ := s.Run(ctx, first); !rn.BySchedule || rn.Kind != KindDrift || rn.Status != StatusQueued || rn.CreatedBy.Valid {
		t.Errorf("run %+v", rn)
	}
	if _, err := s.CreateScheduledDrift(ctx, pid); !errors.Is(err, ErrNotApplicable) {
		t.Errorf("while the last runs: %v", err)
	}
	if _, err := s.CreateRun(ctx, pid, KindDrift, 0); err != nil {
		t.Errorf("a check started by hand: %v", err)
	}
	if _, err := s.CreateScheduledDrift(ctx, pid); !errors.Is(err, ErrNotApplicable) {
		t.Errorf("while a newer check is queued: %v", err)
	}
	s.db.Exec("UPDATE runs SET status = ?", StatusSucceeded)
	if _, err := s.CreateScheduledDrift(ctx, pid); err != nil {
		t.Errorf("once they've finished: %v", err)
	}

}

// Two instances, each sure it leads, at once: one run.
func TestScheduledDriftAcrossInstances(t *testing.T) {
	if os.Getenv("CONN3X_UI_TEST_POSTGRES") == "" {
		t.Skip("set CONN3X_UI_TEST_POSTGRES")
	}
	dsn := pgSchema(t, os.Getenv("CONN3X_UI_TEST_POSTGRES"))
	var both [2]*Store
	for i := range both {
		st, err := Open(dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		both[i] = st
	}
	ctx := context.Background()
	pid, err := both[0].CreateProject(ctx, Project{Name: "web", GitURL: "https://example.com/r.git", GitRef: "main", Path: ".", Conn3xPath: "conn3x"})
	if err != nil {
		t.Fatal(err)
	}
	errs := make(chan error, 20)
	for i := range 20 {
		st := both[i%2]
		go func() { _, err := st.CreateScheduledDrift(ctx, pid); errs <- err }()
	}
	started := 0
	for range 20 {
		switch err := <-errs; {
		case err == nil:
			started++
		case !errors.Is(err, ErrNotApplicable):
			t.Error(err)
		}
	}
	if started != 1 {
		t.Errorf("%d scheduled checks started at once", started)
	}
}

// A run whose instance stopped is ended, with a last line; one an instance
// still has, by its own lease or its project's, is not. On SQLite, which
// calls it only at start, every unfinished run is ended.
func TestEndOrphans(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	pid, _ := s.CreateProject(ctx, Project{Name: "web", GitURL: "https://example.com/r.git", GitRef: "main", Path: ".", Conn3xPath: "conn3x"})
	run := func(instance string, start bool) int64 {
		t.Helper()
		own := s.instance
		s.instance = instance // as a store that instance opened would
		id, err := s.CreateRun(ctx, pid, KindDrift, 0)
		s.instance = own
		if err == nil && start {
			_, err = s.StartRun(ctx, id)
		}
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	line := []byte(`{"type":"conn3x_ui","@message":"gone"}`)
	end := func(id int64) []int64 {
		t.Helper()
		ended, err := s.EndOrphans(ctx, id, StatusFailed, "gone", line)
		if err != nil {
			t.Fatal(err)
		}
		return ended
	}
	isEnded := func(id int64) bool {
		t.Helper()
		r, err := s.Run(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if r.Status != StatusFailed {
			return false
		}
		lines, _, _ := s.Events(ctx, id)
		if r.Error != "gone" || r.FinishedAt.String == "" || len(lines) == 0 || !bytes.Equal(lines[len(lines)-1], line) {
			t.Errorf("run %d ended without its error or last line: %+v %q", id, r, lines)
		}
		return true
	}
	done := run("a", true)
	s.FinishRun(ctx, done, StatusSucceeded, "")

	if !s.Shared() {
		queued, running := run("a", false), run("a", true)
		if ended := end(0); len(ended) != 2 || !isEnded(queued) || !isEnded(running) {
			t.Errorf("ended %v", ended)
		}
		if r, _ := s.Run(ctx, done); r.Status != StatusSucceeded {
			t.Errorf("a finished run became %s", r.Status)
		}
		if ok, err := s.StartRun(ctx, queued); ok || err != nil {
			t.Errorf("an ended run started: %v %v", ok, err)
		}
		return
	}

	older := run("", true)            // made by a release before runs had an instance
	lost := run(lostInstance, true)   // unfinished when the migration ran
	alive := run("alive", false)      // its instance holds its own lease
	waiting := run("waiting", false)  // took the project's lease, not yet started
	crashed := run("crashed", true)   // nobody holds anything
	stolen := run("stolen", false)    // its instance's lease is somebody else's
	cancelled := run("crashed", true) // asked to cancel, nobody to hear it
	for _, l := range [][2]string{{"instance alive", "alive"}, {fmt.Sprintf("project %d", pid), "waiting"}, {"instance stolen", "thief"}} {
		if ok, err := s.Lease(ctx, l[0], l[1], time.Hour); !ok || err != nil {
			t.Fatal(ok, err)
		}
	}
	s.RequestCancel(ctx, cancelled, false)
	ended := end(0)
	if len(ended) != 3 || !isEnded(crashed) || !isEnded(stolen) || !isEnded(cancelled) {
		t.Errorf("ended %v", ended)
	}
	// The project's lease covers older and lost, whoever has it: an older
	// release may still be running them.
	for _, id := range []int64{older, lost, alive, waiting, done} {
		if isEnded(id) {
			t.Errorf("run %d ended", id)
		}
	}
	if ids, _ := s.CancelRequests(ctx); len(ids) != 0 {
		t.Errorf("an ended run's cancel request stays: %v", ids)
	}

	// The project's lease goes before the run starts: it's ended, and then
	// it can't start.
	s.Release(ctx, fmt.Sprintf("project %d", pid), "waiting")
	if ended := end(alive); len(ended) != 0 {
		t.Errorf("with an id, ended %v", ended)
	}
	if ended := end(waiting); len(ended) != 1 || !isEnded(waiting) {
		t.Errorf("ended %v", ended)
	}
	if ended := end(0); len(ended) != 2 || !isEnded(older) || !isEnded(lost) {
		t.Errorf("without the project's lease, ended %v", ended)
	}
	if ok, err := s.StartRun(ctx, waiting); ok || err != nil {
		t.Errorf("an ended run started: %v %v", ok, err)
	}
	// One that started first has the lease, so it isn't ended.
	started := run("waiting", false)
	s.Lease(ctx, fmt.Sprintf("project %d", pid), "waiting", time.Hour)
	if ok, err := s.StartRun(ctx, started); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if ended := end(0); len(ended) != 0 {
		t.Errorf("ended %v", ended)
	}
}

// The last line finds a free seq while a stalled instance still writes
// the run's lines, and a stopped instance's expired lease is removed.
func TestEndOrphansWhileWritten(t *testing.T) {
	s := openShared(t)
	ctx := context.Background()
	pid, _ := s.CreateProject(ctx, Project{Name: "web", GitURL: "https://example.com/r.git", GitRef: "main", Path: ".", Conn3xPath: "conn3x"})
	s.instance = "stalled"
	id, _ := s.CreateRun(ctx, pid, KindDrift, 0)
	if ok, err := s.Lease(ctx, "instance stalled", "stalled", time.Millisecond); !ok || err != nil {
		t.Fatal(ok, err)
	}
	time.Sleep(10 * time.Millisecond)
	stop, written := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(written)
		for {
			select {
			case <-stop:
				return
			default:
			}
			// Not AppendEvent: the stalled instance's lock isn't this one's.
			s.db.ExecContext(ctx, "INSERT INTO run_events (run_id, seq, line) VALUES (?, (SELECT COALESCE(MAX(seq), 0) + 1 FROM run_events WHERE run_id = ?), ?)", id, id, []byte("{}"))
			time.Sleep(100 * time.Microsecond)
		}
	}()
	time.Sleep(20 * time.Millisecond)
	ended, err := s.EndOrphans(ctx, 0, StatusFailed, "gone", []byte(`{"last":true}`))
	close(stop)
	<-written
	if err != nil || len(ended) != 1 {
		t.Fatalf("ended %v: %v", ended, err)
	}
	lines, _, _ := s.Events(ctx, id)
	if !bytes.Contains(bytes.Join(lines, nil), []byte(`{"last":true}`)) {
		t.Error("the last line is missing")
	}
	var n int
	s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM leases WHERE name = 'instance stalled'").Scan(&n)
	if n != 0 {
		t.Error("the stopped instance's lease stays")
	}
}
