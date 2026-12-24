// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package run

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/conn3xorg/conn3x-ui/internal/store"
)

// sharedStores are n stores, as n instances would open, on a schema of its
// own in the PostgreSQL database CONN3X_UI_TEST_POSTGRES names, skipping
// the test without one.
func sharedStores(t *testing.T, n int) []*store.Store {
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
	var out []*store.Store
	for range n {
		st, err := store.Open(u.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })
		out = append(out, st)
	}
	return out
}

func mustNew(t *testing.T, ctx context.Context, st *store.Store, dataDir string) *Runner {
	t.Helper()
	r, err := New(ctx, st, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func shortLeases(t *testing.T) {
	old := [4]time.Duration{runLease, scheduleLease, leaseWait, cancelPoll}
	runLease, scheduleLease, leaseWait, cancelPoll = 2*time.Second, time.Hour, 20*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { runLease, scheduleLease, leaseWait, cancelPoll = old[0], old[1], old[2], old[3] })
}

// Two instances on one database: a project runs on one at a time, one
// starts scheduled checks, and a lease another takes stops the run.
func TestProjectLease(t *testing.T) {
	sts := sharedStores(t, 2)
	st := sts[0]
	shortLeases(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	a, b := mustNew(t, ctx, st, t.TempDir()), mustNew(t, ctx, sts[1], t.TempDir())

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
	sts := sharedStores(t, 2)
	st := sts[0]
	shortLeases(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	a, b := mustNew(t, ctx, st, t.TempDir()), mustNew(t, ctx, sts[1], t.TempDir())
	pid, err := st.CreateProject(ctx, store.Project{Name: "web", GitURL: "https://example.com/r.git", GitRef: "main", Path: ".", Conn3xPath: "conn3x"})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := st.CreateRun(ctx, pid, store.KindPlan, 0)
	runCtx, cancel := context.WithCancelCause(ctx)
	c := &control{ctx: runCtx, cancel: cancel, stopNow: make(chan struct{})}
	a.mu.Lock()
	a.active[id] = c
	a.mu.Unlock()
	watched := make(chan struct{})
	go func() { a.watchCancels(ctx); close(watched) }()

	if err := b.Cancel(id, false); err != nil {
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
	// Both instances' run pages show it finishing its steps.
	for _, r := range []*Runner{a, b} {
		if cancelled, now, err := r.Stopping(ctx, id); !cancelled || now || err != nil {
			t.Errorf("stopping: %v %v %v", cancelled, now, err)
		}
	}
	select {
	case <-c.stopNow:
		t.Error("Cancel stopped the run now")
	case <-time.After(5 * cancelPoll):
	}
	// Stop now on b reaches a as the second interrupt.
	if err := b.Cancel(id, true); err != nil {
		t.Fatal(err)
	}
	select {
	case <-c.stopNow:
	case <-time.After(5 * time.Second):
		t.Error("b's Stop now never reached a")
	}
	if cancelled, now, err := b.Stopping(ctx, id); !cancelled || !now || err != nil {
		t.Errorf("stopping now: %v %v %v", cancelled, now, err)
	}
	stop()
	<-watched

	st.FinishRun(context.Background(), id, store.StatusCancelled, "")
	if err := b.Cancel(id, false); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("cancel of a finished run: %v", err)
	}
}

// A renewal that errs, or hangs on the database past its own timeout,
// still stops the run by half the lease, and a stop ends keep at once.
func TestLeaseRenewalFails(t *testing.T) {
	shortLeases(t)
	st, err := store.Open(filepath.Join(t.TempDir(), "ui.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	r := mustNew(t, context.Background(), st, t.TempDir())
	hang := make(chan struct{})
	defer close(hang)
	for name, renew := range map[string]func(context.Context) (bool, error){
		"errors":           func(context.Context) (bool, error) { return false, errors.New("connection refused") },
		"hangs":            func(context.Context) (bool, error) { <-hang; return true, nil }, // ignores its context
		"another has it":   func(context.Context) (bool, error) { return false, nil },
		"times out on ctx": func(ctx context.Context) (bool, error) { <-ctx.Done(); return false, ctx.Err() },
	} {
		lost := make(chan error, 1)
		began := time.Now()
		stop := r.keep(1, began, renew, func(err error) { lost <- err })
		select {
		case err := <-lost:
			if !errors.Is(err, ErrLostLease) {
				t.Errorf("%s: lost with %v", name, err)
			}
			if d := time.Since(began); d > runLease/2+runLease/8 {
				t.Errorf("%s: stopped after %v, past half the lease", name, d)
			}
		case <-time.After(runLease):
			t.Errorf("%s: the run kept going past the lease", name)
		}
		stop()
	}

	// Renewals that work keep it going past the lease, until stop.
	lost := make(chan error, 1)
	stop := r.keep(1, time.Now(), func(context.Context) (bool, error) { return true, nil }, func(err error) { lost <- err })
	select {
	case err := <-lost:
		t.Errorf("renewed, yet lost: %v", err)
	case <-time.After(2 * runLease):
	}
	stop()
}

// A plan or report is taken only as a regular file of a sane size: a run
// could leave a link to the credentials key, or a file to fill the memory.
func TestReadRunWritten(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(t.TempDir(), "key")
	os.WriteFile(secret, []byte("the key"), 0o600)
	os.WriteFile(filepath.Join(dir, "plan.bin"), []byte("plan"), 0o600)
	os.Symlink(secret, filepath.Join(dir, "link.json"))
	os.Mkdir(filepath.Join(dir, "dir.json"), 0o700)
	big, _ := os.Create(filepath.Join(dir, "big.bin"))
	big.Truncate(maxRunFile + 1)
	big.Close()

	if b, err := ReadRunWritten(filepath.Join(dir, "plan.bin")); err != nil || string(b) != "plan" {
		t.Errorf("plan: %q %v", b, err)
	}
	if _, err := ReadRunWritten(filepath.Join(dir, "none.json")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	for _, name := range []string{"link.json", "dir.json", "big.bin"} {
		if b, err := ReadRunWritten(filepath.Join(dir, name)); err == nil {
			t.Errorf("%s read: %q", name, b)
		}
	}
}

// Reap fails a run whose instance stopped and leaves a live instance's;
// Cancel ends a stopped instance's run itself, as nobody else would; and
// a run ended while it waited for its project doesn't run once it gets it.
func TestReap(t *testing.T) {
	sts := sharedStores(t, 3)
	st, gone := sts[0], sts[2] // gone has no runner, as if it had stopped
	shortLeases(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	a, b := mustNew(t, ctx, st, t.TempDir()), mustNew(t, ctx, sts[1], t.TempDir())
	p := store.Project{Name: "web", GitURL: "https://example.com/r.git", GitRef: "main", Path: ".", Conn3xPath: "conn3x"}
	var err error
	if p.ID, err = st.CreateProject(ctx, p); err != nil {
		t.Fatal(err)
	}
	run := func(on *store.Store, start bool) int64 {
		t.Helper()
		id, err := on.CreateRun(ctx, p.ID, store.KindDrift, 0)
		if err == nil && start {
			_, err = st.StartRun(ctx, id)
		}
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	status := func(id int64) store.Run {
		t.Helper()
		r, err := st.Run(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	live, dead := run(st, false), run(gone, true)
	time.Sleep(runLease / 4) // a few of a's renewals
	b.Reap(ctx)
	if r := status(dead); r.Status != store.StatusFailed || r.Error != ErrInstanceStopped.Error() {
		t.Errorf("stopped instance's run: %s %q", r.Status, r.Error)
	}
	if r := status(live); r.Status != store.StatusQueued {
		t.Errorf("live instance's run: %s", r.Status)
	}

	orphan := run(gone, false)
	if err := b.Cancel(orphan, false); err != nil {
		t.Fatal(err)
	}
	if r := status(orphan); r.Status != store.StatusCancelled {
		t.Errorf("cancelled orphan is %s", r.Status)
	}
	if ids, _ := st.CancelRequests(ctx); len(ids) != 0 {
		t.Errorf("cancel requests nobody will hear: %v", ids)
	}
	st.FinishRun(ctx, live, store.StatusSucceeded, "")

	// a stops renewing its own lease while its run waits for the project.
	inst := "instance " + a.instance
	st.Release(ctx, inst, a.instance)
	if ok, err := st.Lease(ctx, inst, "thief", time.Hour); !ok || err != nil {
		t.Fatal(ok, err)
	}
	lease := projectLease(p.ID)
	if ok, err := st.Lease(ctx, lease, "thief", time.Hour); !ok || err != nil {
		t.Fatal(ok, err)
	}
	waiting, _ := st.CreateRun(ctx, p.ID, store.KindDrift, 0)
	ran, returned := false, make(chan struct{})
	go func() {
		a.run(waiting, p, func(context.Context, []string) error { ran = true; return nil })
		close(returned)
	}()
	for deadline := time.Now().Add(5 * time.Second); status(waiting).Status != store.StatusFailed; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the waiting run of a stopped instance wasn't ended")
		}
		b.Reap(ctx)
	}
	st.Release(ctx, lease, "thief")
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("the ended run kept waiting")
	}
	if r := status(waiting); ran || r.Status != store.StatusFailed {
		t.Errorf("an ended run ran (%v), or became %s", ran, r.Status)
	}
	if ok, _ := st.Lease(ctx, lease, "next", time.Hour); !ok {
		t.Error("the ended run kept its project's lease")
	}
}

// An instance that can't take its own lease doesn't start, as the others
// would end its runs; once it leaves, its lease is free.
func TestInstanceLease(t *testing.T) {
	sts := sharedStores(t, 1)
	st := sts[0]
	shortLeases(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	name := "instance " + st.Instance()
	if ok, err := st.Lease(ctx, name, "thief", time.Hour); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if _, err := New(ctx, st, t.TempDir()); err == nil {
		t.Fatal("started without its lease")
	}
	st.Release(ctx, name, "thief")
	r := mustNew(t, ctx, st, t.TempDir())
	if ok, _ := st.Lease(ctx, name, "next", time.Hour); ok {
		t.Fatal("its lease wasn't taken")
	}
	stop()
	r.Leave()
	if ok, _ := st.Lease(context.Background(), name, "next", time.Hour); !ok {
		t.Error("its lease stayed after it left")
	}
}

// reapWatch is a project with a webhook and email that hear about its
// runs, and a way to leave a plan of it as a stopped instance would.
type reapWatch struct {
	p      store.Project
	mailer *fakeMailer
	mu     sync.Mutex
	hooks  []Notification
}

func newReapWatch(t *testing.T, st *store.Store) *reapWatch {
	t.Helper()
	w := &reapWatch{mailer: &fakeMailer{}}
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var n Notification
		if err := json.NewDecoder(r.Body).Decode(&n); err != nil {
			t.Errorf("decode webhook: %v", err)
		}
		w.mu.Lock()
		w.hooks = append(w.hooks, n)
		w.mu.Unlock()
	}))
	t.Cleanup(hook.Close)
	w.p = store.Project{Name: "web", GitURL: "https://example.com/r.git", GitRef: "main", Path: ".", Conn3xPath: "conn3x", WebhookURL: hook.URL, NotifyEmail: "ops@example.com"}
	var err error
	if w.p.ID, err = st.CreateProject(context.Background(), w.p); err != nil {
		t.Fatal(err)
	}
	return w
}

// leave starts a plan of w's project on st, by userID, with a line naming
// host web1, and returns it. Nothing runs it.
func (w *reapWatch) leave(t *testing.T, st *store.Store, userID int64) int64 {
	t.Helper()
	ctx := context.Background()
	id, err := st.CreateRun(ctx, w.p.ID, store.KindPlan, userID)
	if err == nil {
		_, err = st.StartRun(ctx, id)
	}
	if err == nil {
		_, err = st.AppendEvent(ctx, id, []byte(`{"@level":"info","@message":"planned","type":"planned_change","change":{"resource":{"addr":"conn3x_command.box__build[\"web1\"]","resource_type":"conn3x_command","resource_name":"box__build","conn3x":{"circuit":"box","step":"build","host":"web1"}},"action":"create"}}`))
	}
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (w *reapWatch) take() []Notification {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := w.hooks
	w.hooks = nil
	return out
}

func (w *reapWatch) runner(t *testing.T, ctx context.Context, st *store.Store) *Runner {
	t.Helper()
	r := mustNew(t, ctx, st, t.TempDir())
	r.Log = log.New(io.Discard, "", 0)
	r.Mailer = w.mailer
	return r
}

// A run Reap ends tells its project's webhook and email what a plan that
// failed by itself would, and records its hosts; reaping again tells
// nobody twice.
func TestReapTells(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "ui.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	w := newReapWatch(t, st)
	alice, err := st.CreateUser(ctx, "alice", "password123")
	if err != nil {
		t.Fatal(err)
	}
	id := w.leave(t, st, alice)
	r := w.runner(t, ctx, st)
	r.Reap(ctx)
	r.Wait()

	text := fmt.Sprintf("Conn3x: alice's plan of web failed (run %d)", id)
	ns := w.take()
	if len(ns) != 1 {
		t.Fatalf("got %d webhooks, want 1: %+v", len(ns), ns)
	}
	if n := ns[0]; n.Project != "web" || n.RunID != id || n.Status != store.StatusFailed || n.Outcome != "" ||
		n.Link != fmt.Sprintf("/runs/%d", id) || !slices.Equal(n.Hosts, []string{"web1"}) || n.Text != text {
		t.Errorf("unexpected notification: %+v", n)
	}
	if emails := w.mailer.take(); len(emails) != 1 || !strings.Contains(emails[0], text) || !strings.Contains(emails[0], "Hosts: web1") {
		t.Errorf("unexpected emails: %q", emails)
	}
	if runs, err := st.History(ctx, store.Filter{Host: "web1"}, 10, 0); err != nil || len(runs) != 1 || runs[0].ID != id {
		t.Errorf("web1's runs: %v, %v", runs, err)
	}

	r.Reap(ctx)
	r.Wait()
	if ns, emails := w.take(), w.mailer.take(); len(ns) != 0 || len(emails) != 0 {
		t.Errorf("told again: %+v %q", ns, emails)
	}

	// The UI starts stopping once Reap has ended a run: it's told anyway,
	// as it's no longer an orphan and nobody else would tell it.
	stopping, stop := context.WithCancel(ctx)
	r = w.runner(t, stopping, st)
	id = w.leave(t, st, alice)
	if ended, err := st.EndOrphans(ctx, id, store.StatusFailed, ErrInstanceStopped.Error(), noteLine("Error: "+ErrInstanceStopped.Error())); err != nil || len(ended) != 1 {
		t.Fatal(ended, err)
	}
	stop()
	r.reaped(id)
	if ns, emails := w.take(), w.mailer.take(); len(ns) != 1 || ns[0].RunID != id || len(emails) != 1 {
		t.Errorf("reaped while stopping: %+v %q", ns, emails)
	}
	if !r.quiet(id) {
		t.Error("a run the interrupt ended would be told while stopping")
	}
}

// Two instances reaping the same stopped instance's runs at once tell each
// run's project once, and the stopped instance, should it come back,
// can't finish them again.
func TestReapTellsOnce(t *testing.T) {
	sts := sharedStores(t, 3)
	gone := sts[2] // no runner, as if it had stopped
	shortLeases(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	w := newReapWatch(t, sts[0])
	a, b := w.runner(t, ctx, sts[0]), w.runner(t, ctx, sts[1])
	var ids []int64
	for range 8 {
		ids = append(ids, w.leave(t, gone, 0))
	}

	start := make(chan struct{})
	var reapers sync.WaitGroup
	for _, r := range []*Runner{a, b, a, b} {
		reapers.Go(func() {
			<-start
			r.Reap(ctx)
		})
	}
	close(start)
	reapers.Wait()
	a.Wait()
	b.Wait()

	told := map[int64]int{}
	for _, n := range w.take() {
		told[n.RunID]++
	}
	for _, id := range ids {
		if told[id] != 1 {
			t.Errorf("run %d told %d times", id, told[id])
		}
		if ok, err := gone.FinishRun(ctx, id, store.StatusSucceeded, ""); ok || err != nil {
			t.Errorf("run %d finished again: %v %v", id, ok, err)
		}
	}
	if len(told) != len(ids) {
		t.Errorf("told about %d runs, want %d: %v", len(told), len(ids), told)
	}
	if emails := w.mailer.take(); len(emails) != len(ids) {
		t.Errorf("%d emails, want %d", len(emails), len(ids))
	}
}
