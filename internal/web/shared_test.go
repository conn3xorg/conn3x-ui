// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package web

import (
	"bufio"
	"context"
	"database/sql"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/conn3xorg/conn3x-ui/internal/run"
	"github.com/conn3xorg/conn3x-ui/internal/store"
)

// testDSN is a new store's database: a SQLite file in data, or with
// CONN3X_UI_TEST_POSTGRES set to a postgres:// URL, a schema of its own in
// that database, dropped when the test ends.
func testDSN(t *testing.T, data string) string {
	t.Helper()
	dsn := os.Getenv("CONN3X_UI_TEST_POSTGRES")
	if dsn == "" {
		return filepath.Join(data, "ui.db")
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
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String()
}

// TestTwoInstances runs two UIs on one PostgreSQL database, each with its
// own data directory, as two hosts behind a load balancer would: a
// sign-in, a plan's live output, its apply, its report and a cancel each
// work from either one.
func TestTwoInstances(t *testing.T) {
	if os.Getenv("CONN3X_UI_TEST_POSTGRES") == "" {
		t.Skip("set CONN3X_UI_TEST_POSTGRES")
	}
	a := setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	stB, err := store.Open(a.dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stB.Close() })
	runnerB, err := run.New(ctx, stB, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Schedule watches for cancels asked for on the other instance.
	scheduled := make(chan struct{}, 2)
	go func() { a.runner.Schedule(ctx); scheduled <- struct{}{} }()
	go func() { runnerB.Schedule(ctx); scheduled <- struct{}{} }()
	t.Cleanup(func() { cancel(); <-scheduled; <-scheduled; a.runner.Wait(); runnerB.Wait() })
	srvB := httptest.NewServer(New(stB, runnerB))
	t.Cleanup(srvB.Close)
	// One browser: the same cookies reach whichever instance answers.
	b := &client{t, srvB.URL, a.Client}

	exe, _ := os.Executable()
	repo, _ := gitServer(t, map[string]string{"circuits/main.tf": "# circuits\n"})
	a.login(t)
	project := a.createProject(t, "web", repo, "circuits", exe, "CONN3X_FAKE=plan\n")

	// Planned on A, watched and applied on B, whose data directory has
	// no saved plan.
	resp := a.post(project+"/plan", url.Values{"csrf": {a.csrf("/")}})
	planPath := resp.Header.Get("Location")
	es, err := b.Get(b.base + planPath + "/events")
	if err != nil {
		t.Fatal(err)
	}
	events, done := readEvents(bufio.NewScanner(es.Body), nil)
	es.Body.Close()
	if !done || !strings.Contains(strings.Join(events, "\n"), "Plan: 2 to add") {
		t.Fatalf("plan's stream on B, done %v:\n%s", done, strings.Join(events, "\n"))
	}
	applyPath, events := b.apply(t, planPath)
	if rn, _ := stB.Run(context.Background(), 2); rn.Status != store.StatusSucceeded {
		t.Fatalf("apply on B %+v:\n%s", rn, strings.Join(events, "\n"))
	}
	if resp, report := a.get(applyPath + "/report"); resp.StatusCode != 200 || !strings.Contains(report, `"format_version":"1"`) {
		t.Errorf("B's report from A: %d %s", resp.StatusCode, report)
	}

	// Started on A, cancelled on B.
	hang := a.createProject(t, "hang", repo, "circuits", exe, "CONN3X_FAKE=hang")
	runPath, es := a.start(t, hang+"/plan")
	defer es.Body.Close()
	sc := bufio.NewScanner(es.Body)
	versions := 0
	if _, done := readEvents(sc, func(s string) bool { versions += strings.Count(s, "Conn3x v0.21.0"); return versions == 2 }); done {
		t.Fatal("plan finished on its own")
	}
	if resp := b.post(runPath+"/cancel", url.Values{"csrf": {b.csrf("/")}}); resp.StatusCode != 303 {
		t.Fatalf("cancel on B: %d", resp.StatusCode)
	}
	if _, done := readEvents(sc, nil); !done {
		t.Fatalf("stream ended without done: %v", sc.Err())
	}
	if rn, _ := stB.Run(context.Background(), runID(t, runPath)); rn.Status != store.StatusCancelled {
		t.Errorf("run cancelled on B %+v", rn)
	}
	if resp := b.post(runPath+"/cancel", url.Values{"csrf": {b.csrf("/")}}); resp.StatusCode != 409 {
		t.Errorf("cancel of a finished run on B: %d", resp.StatusCode)
	}

	// Started on A, cancelled on A, stopped now on B.
	finishing := a.createProject(t, "finishing", repo, "circuits", exe, "CONN3X_FAKE=finishing")
	runPath, es2 := a.start(t, finishing+"/plan")
	defer es2.Body.Close()
	sc = bufio.NewScanner(es2.Body)
	versions = 0
	if _, done := readEvents(sc, func(s string) bool { versions += strings.Count(s, "Conn3x v0.21.0"); return versions == 2 }); done {
		t.Fatal("plan finished on its own")
	}
	if resp := a.post(runPath+"/cancel", url.Values{"csrf": {a.csrf("/")}}); resp.StatusCode != 303 {
		t.Fatalf("cancel on A: %d", resp.StatusCode)
	}
	if _, done := readEvents(sc, func(s string) bool { return strings.Contains(s, "first interrupt") }); done {
		t.Fatal("the first interrupt ended the run")
	}
	if _, body := b.get(runPath + "/status"); !strings.Contains(body, `action="`+runPath+`/stop"`) {
		t.Errorf("B doesn't offer Stop now:\n%s", body)
	}
	if resp := b.post(runPath+"/stop", url.Values{"csrf": {b.csrf("/")}}); resp.StatusCode != 303 {
		t.Fatalf("Stop now on B: %d", resp.StatusCode)
	}
	events, done = readEvents(sc, nil)
	if !done {
		t.Fatalf("stream ended without done: %v", sc.Err())
	}
	if rn, _ := stB.Run(context.Background(), runID(t, runPath)); rn.Status != store.StatusCancelled || !strings.Contains(strings.Join(events, "\n"), "Stop now: Conn3x kills") {
		t.Errorf("run stopped now on B %+v:\n%s", rn, strings.Join(events, "\n"))
	}
}
