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
		query string
		want  []string
	}{
		"runs":      {runCountsQuery, []string{"SCAN r USING COVERING INDEX runs_counts"}},
		"drift":     {driftHostsQuery, []string{"SEARCH runs USING INDEX runs_project", "SEARCH h USING INDEX sqlite_autoindex_run_hosts_1 (run_id=?)"}},
		"approvals": {approvalsQuery, []string{"SEARCH r USING INDEX runs_project", "SEARCH a USING COVERING INDEX runs_plan", "SEARCH h USING INDEX sqlite_autoindex_run_hosts_1 (run_id=?)"}},
	} {
		plan := queryPlan(t, s, c.query)
		joined := strings.Join(plan, "\n")
		for _, w := range c.want {
			if !strings.Contains(joined, w) {
				t.Errorf("%s: plan lacks %q:\n%s", name, w, joined)
			}
		}
		for _, l := range plan {
			if strings.HasPrefix(l, "SCAN") && !strings.Contains(l, "COVERING INDEX") && !strings.HasPrefix(l, "SCAN p") {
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
			t.Logf("%d runs, analyzed %v, %s: %v\n%s", runs, analyzed, name, time.Since(start), strings.Join(queryPlan(t, s, c.query), "\n"))
		}
	}
}

// RunCounts adds up how long finished runs took, in seconds, and leaves
// out runs that never started or haven't finished.
func TestRunCounts(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "ui.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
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
