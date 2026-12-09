// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package store

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"database/sql"
)

// The metrics queries read indexes, not whole tables: a scrape every 15
// seconds mustn't read every run's row.
func TestMetricsQueryPlans(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "ui.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for name, c := range map[string]struct {
		query     string
		want, not []string
	}{
		// run_counts has a row per project, kind and status, so reading it
		// all is fine; the runs table must not be read at all.
		"runs":      {runCountsQuery, []string{"SCAN c"}, []string{"runs_counts", "SCAN r", "SEARCH r"}},
		"drift":     {driftHostsQuery, []string{"SEARCH runs USING INDEX runs_project", "SEARCH h USING INDEX sqlite_autoindex_run_hosts_1 (run_id=?)"}, nil},
		"approvals": {approvalsQuery, []string{"SEARCH r USING INDEX runs_project", "SEARCH a USING COVERING INDEX runs_plan", "SEARCH h USING INDEX sqlite_autoindex_run_hosts_1 (run_id=?)"}, nil},
	} {
		plan := queryPlan(t, s, c.query)
		joined := strings.Join(plan, "\n")
		for _, w := range c.want {
			if !strings.Contains(joined, w) {
				t.Errorf("%s: plan lacks %q:\n%s", name, w, joined)
			}
		}
		for _, n := range c.not {
			if strings.Contains(joined, n) {
				t.Errorf("%s: plan has %q:\n%s", name, n, joined)
			}
		}
		for _, l := range plan {
			if strings.HasPrefix(l, "SCAN") && !strings.Contains(l, "COVERING INDEX") && !strings.HasPrefix(l, "SCAN p") && !strings.HasPrefix(l, "SCAN c") {
				t.Errorf("%s: reads a whole table: %s", name, l)
			}
		}
	}
}

func queryPlan(t *testing.T, s *Store, query string) []string {
	t.Helper()
	rows, err := s.db.Query("EXPLAIN QUERY PLAN " + query)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		rows.Scan(&id, &parent, &unused, &detail)
		plan = append(plan, detail)
	}
	return plan
}

// TestMetricsScale times a scrape's queries on a store with many runs.
// It's opt-in, METRICS_SCALE_RUNS=100000,1000000.
func TestMetricsScale(t *testing.T) {
	env := os.Getenv("METRICS_SCALE_RUNS")
	if env == "" {
		t.Skip("set METRICS_SCALE_RUNS, such as 100000,1000000")
	}
	for _, n := range splitInts(t, env) {
		t.Run(strconv.Itoa(n), func(t *testing.T) { metricsScale(t, n) })
	}
}

func metricsScale(t *testing.T, runs int) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "ui.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const projects = 50
	tx, _ := s.db.Begin()
	for p := 1; p <= projects; p++ {
		tx.Exec("INSERT INTO projects (id, name, git_url, git_ref, path, conn3x_path, env, created_at, updated_at) VALUES (?, ?, '', 'main', '.', 'conn3x', '', '', '')", p, fmt.Sprintf("project-%d", p))
	}
	kinds := []string{KindPlan, KindApply, KindDrift}
	statuses := []string{StatusSucceeded, StatusSucceeded, StatusSucceeded, StatusFailed, StatusCancelled}
	body := strings.Repeat("x", 2000) // an event body, as a run started by an alert keeps
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 1; i <= runs; i++ {
		start := t0.Add(time.Duration(i) * time.Minute)
		kind := kinds[i%3]
		outcome := ""
		if kind == KindDrift {
			outcome = OutcomeClean
		}
		if _, err := tx.Exec("INSERT INTO runs (project_id, kind, status, created_at, started_at, finished_at, outcome, event_body) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
			i%projects+1, kind, statuses[i%5], start.Format(time.RFC3339), start.Format(time.RFC3339), start.Add(90*time.Second).Format(time.RFC3339), outcome, body); err != nil {
			t.Fatal(err)
		}
		if i%10 == 0 {
			tx.Exec("INSERT INTO run_hosts (run_id, host, outcome) VALUES (?, 'web1', 'changes')", i)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	// Timed as the UI leaves the store, with no statistics, and again after
	// ANALYZE, in case someone runs it.
	for _, analyzed := range []bool{false, true} {
		if analyzed {
			s.db.Exec("ANALYZE")
		}
		for name, c := range map[string]struct {
			query string
			f     func() error
		}{
			"runs":      {runCountsQuery, func() error { _, err := s.RunCounts(ctx); return err }},
			"drift":     {driftHostsQuery, func() error { _, err := s.DriftHosts(ctx); return err }},
			"approvals": {approvalsQuery, func() error { _, err := s.ApprovalsWaiting(ctx); return err }},
		} {
			start := time.Now()
			if err := c.f(); err != nil {
				t.Fatal(err)
			}
			took := time.Since(start)
			t.Logf("%d runs, analyzed %v, %s: %v\n%s", runs, analyzed, name, took, strings.Join(queryPlan(t, s, c.query), "\n"))
			// Each scrape holds the store's only connection
			// (conn3xorg/conn3x#1890).
			if took > 10*time.Millisecond {
				t.Errorf("%d runs, analyzed %v, %s took %v, over 10ms", runs, analyzed, name, took)
			}
		}
	}
}

// RunCounts adds up how long finished runs took, in seconds, and leaves
// out runs that never started or haven't finished.
func TestRunCounts(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	pid, _ := s.CreateProject(ctx, Project{Name: "web", GitURL: "https://example.invalid/web.git", Path: "."})
	for _, r := range []struct{ status, started, finished string }{
		{StatusSucceeded, "2026-12-01T10:00:00Z", "2026-12-01T10:01:30Z"},
		{StatusSucceeded, "2026-12-01T11:00:00Z", "2026-12-01T11:00:10Z"},
		{StatusCancelled, "", "2026-12-01T12:00:00Z"}, // cancelled while queued
		{StatusRunning, "2026-12-01T13:00:00Z", ""},
	} {
		if _, err := s.db.Exec("INSERT INTO runs (project_id, kind, status, created_at, started_at, finished_at) VALUES (?, 'plan', ?, '', NULLIF(?, ''), NULLIF(?, ''))", pid, r.status, r.started, r.finished); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.RunCounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []RunCount{
		{Project: "web", Kind: "plan", Status: StatusCancelled, Runs: 1},
		{Project: "web", Kind: "plan", Status: StatusRunning, Runs: 1},
		{Project: "web", Kind: "plan", Status: StatusSucceeded, Runs: 2, Timed: 2, Seconds: 100},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

// recountQuery counts every run the slow way, reading the runs table, as
// /metrics did before run_counts.
const recountQuery = `SELECT p.name, r.kind, r.status, COUNT(*),
	COUNT(r.started_at IS NOT NULL AND r.finished_at IS NOT NULL OR NULL),
	COALESCE(SUM(unixepoch(r.finished_at) - unixepoch(r.started_at)), 0)
	FROM runs r JOIN projects p ON p.id = r.project_id
	GROUP BY r.project_id, p.name, r.kind, r.status ORDER BY r.project_id, r.kind, r.status`

func recount(t *testing.T, db interface {
	Query(string, ...any) (*sql.Rows, error)
}, pg bool) string {
	t.Helper()
	query := recountQuery
	if pg {
		query = strings.ReplaceAll(strings.ReplaceAll(query, "unixepoch(r.finished_at)", "extract(epoch FROM r.finished_at::timestamptz)::bigint"),
			"unixepoch(r.started_at)", "extract(epoch FROM r.started_at::timestamptz)::bigint")
	}
	rows, err := db.Query(query)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []RunCount
	for rows.Next() {
		var c RunCount
		if err := rows.Scan(&c.Project, &c.Kind, &c.Status, &c.Runs, &c.Timed, &c.Seconds); err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	return fmt.Sprint(out)
}

// run_counts follows every way a run is written: queued, started,
// finished, moved by hand, deleted, and its project deleted.
func TestRunCountsMaintained(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	check := func(step string) {
		t.Helper()
		got, err := s.RunCounts(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if want := recount(t, s.db, s.db.pg); fmt.Sprint(got) != want {
			t.Errorf("after %s:\ngot  %+v\nwant %s", step, got, want)
		}
	}
	web, _ := s.CreateProject(ctx, Project{Name: "web", GitURL: "https://example.invalid/web.git", Path: "."})
	db, _ := s.CreateProject(ctx, Project{Name: "db", GitURL: "https://example.invalid/db.git", Path: "."})
	var ids []int64
	for _, p := range []int64{web, web, web, db, db} {
		id, err := s.CreateRun(ctx, p, KindPlan, 0)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	check("queue")
	for _, id := range ids[:4] {
		s.StartRun(ctx, id)
	}
	check("start")
	s.FinishRun(ctx, ids[0], StatusSucceeded, "")
	s.FinishRun(ctx, ids[1], StatusFailed, "boom")
	s.FinishRun(ctx, ids[3], StatusSucceeded, "")
	s.FinishRun(ctx, ids[4], StatusCancelled, "") // cancelled while queued
	check("finish")
	// Durations that aren't whole runs of now(): 90 s and 10 s.
	s.db.Exec("UPDATE runs SET started_at = '2026-12-01T10:00:00Z', finished_at = '2026-12-01T10:01:30Z' WHERE id = ?", ids[0])
	s.db.Exec("UPDATE runs SET started_at = '2026-12-01T11:00:00Z', finished_at = '2026-12-01T11:00:10Z', kind = 'drift', project_id = ? WHERE id = ?", db, ids[1])
	s.SetRunOutcome(ctx, ids[1], OutcomeClean)
	check("update")
	s.db.Exec("DELETE FROM runs WHERE id = ?", ids[2])
	check("delete run")
	if err := s.DeleteProject(ctx, db); err != nil {
		t.Fatal(err)
	}
	check("delete project")
	var left int
	s.db.QueryRow("SELECT COUNT(*) FROM run_counts WHERE project_id = ?", db).Scan(&left)
	if left != 0 {
		t.Errorf("a deleted project keeps %d run_counts rows", left)
	}
}

// The migration that adds run_counts fills it from the runs already
// there, so a store that upgrades reports the same totals as before.
func TestRunCountsSeed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ui.db")
	db, err := sql.Open("sqlite", path+"?_pragma=foreign_keys(ON)")
	if err != nil {
		t.Fatal(err)
	}
	const before = 21 // the schema before run_counts
	for i, m := range migrations[:before] {
		if _, err := db.Exec(m); err != nil {
			t.Fatalf("migration %d: %v", i+1, err)
		}
	}
	db.Exec(fmt.Sprintf("PRAGMA user_version = %d", before))
	for p, name := range []string{"web", "db"} {
		db.Exec("INSERT INTO projects (id, name, git_url, git_ref, path, conn3x_path, env, created_at, updated_at) VALUES (?, ?, '', 'main', '.', 'conn3x', '', '', '')", p+1, name)
	}
	for i, r := range []struct{ kind, status, started, finished string }{
		{KindPlan, StatusSucceeded, "2026-12-01T10:00:00Z", "2026-12-01T10:01:30Z"},
		{KindPlan, StatusSucceeded, "2026-12-01T11:00:00Z", "2026-12-01T11:00:10Z"},
		{KindApply, StatusFailed, "2026-12-01T12:00:00Z", "2026-12-01T12:00:05Z"},
		{KindDrift, StatusCancelled, "", "2026-12-01T12:00:00Z"},
		{KindDrift, StatusRunning, "2026-12-01T13:00:00Z", ""},
		{KindPlan, StatusQueued, "", ""},
	} {
		if _, err := db.Exec("INSERT INTO runs (project_id, kind, status, created_at, started_at, finished_at) VALUES (?, ?, ?, '', NULLIF(?, ''), NULLIF(?, ''))", i%2+1, r.kind, r.status, r.started, r.finished); err != nil {
			t.Fatal(err)
		}
	}
	want := recount(t, db, false)
	db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got, err := s.RunCounts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got) != want {
		t.Errorf("got  %+v\nwant %s", got, want)
	}
}
