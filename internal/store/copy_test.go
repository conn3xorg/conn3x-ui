// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package store

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A SQLite store copied into PostgreSQL has the same rows, its credentials
// and event rule secrets open with the same key, its saved plans move from
// -data into run_files sealed, and new rows carry on after the copied IDs.
func TestCopyFrom(t *testing.T) {
	dsn := os.Getenv("CONN3X_UI_TEST_POSTGRES")
	if dsn == "" {
		t.Skip("set CONN3X_UI_TEST_POSTGRES")
	}
	ctx := context.Background()
	key := bytes.Repeat([]byte{7}, 32)
	data := t.TempDir()
	src, err := Open(filepath.Join(data, "conn3x-ui.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	src.SetKey(key)

	uid, _ := src.CreateUser(ctx, "alice", "pw")
	src.SetUser(ctx, uid, true, false)
	if _, _, err := src.Login(ctx, "alice", "pw", time.Hour); err != nil {
		t.Fatal(err)
	}
	pid, _ := src.CreateProject(ctx, Project{Name: "web", GitURL: "https://example.com/r.git", GitRef: "main", Path: ".", Conn3xPath: "conn3x"})
	src.SetRole(ctx, pid, uid, "planner")
	if err := src.SetCredential(ctx, pid, "Token", "env", []byte("hunter2")); err != nil {
		t.Fatal(err)
	}
	rule, secret, err := src.CreateEventRule(ctx, EventRule{ProjectID: pid, Name: "disk", Mode: "report"})
	if err != nil {
		t.Fatal(err)
	}
	src.SeeDelivery(ctx, rule.ID, "d1")
	plan, _ := src.CreateRun(ctx, pid, KindPlan, uid)
	src.StartRun(ctx, plan)
	src.AppendEvent(ctx, plan, []byte("bytes \x00\xff kept"))
	src.SetRunHosts(ctx, plan, map[string]string{"h1": "changed"})
	src.FinishRun(ctx, plan, StatusSucceeded, "")
	apply, err := src.CreateApply(ctx, plan, uid)
	if err != nil {
		t.Fatal(err)
	}
	src.FinishRun(ctx, apply, StatusSucceeded, "")
	// More than one INSERT's worth.
	var results []StepResult
	for i := range 2*copyRows + 1 {
		results = append(results, StepResult{Host: fmt.Sprint("h", i), Step: "pkg", Kind: ResultApplied, Action: "create", Elapsed: 1.5})
	}
	src.SaveStepResults(ctx, apply, pid, results)
	src.SaveFacts(ctx, pid, "h1", "ssh", map[string]any{"os": "linux"}, apply)
	if _, err := src.CreateAPIToken(ctx, uid, "ci", 30, "read", 0); err != nil {
		t.Fatal(err)
	}
	// SQLite keeps what it's given: bytes in a TEXT column, text in a
	// BLOB, backslash and all.
	if _, err := src.db.Exec("UPDATE projects SET env = CAST('A=1' AS BLOB)"); err != nil {
		t.Fatal(err)
	}
	if _, err := src.db.Exec(`INSERT INTO run_events VALUES (?, 99, 'text \\x41 line')`, plan); err != nil {
		t.Fatal(err)
	}
	src.Audit(ctx, Entry{UserID: uid, UserName: "alice", Action: "project created", Detail: "web"})
	for id, name := range map[int64]string{plan: "plan.bin", apply: "report.json"} {
		dir := filepath.Join(data, "runs", fmt.Sprint(id))
		os.MkdirAll(dir, 0o700)
		os.WriteFile(filepath.Join(dir, name), []byte("hunter2 in "+name), 0o600)
	}
	readFile := func(id int64, name string) ([]byte, error) {
		return os.ReadFile(filepath.Join(data, "runs", fmt.Sprint(id), name))
	}

	dst, err := Open(pgSchema(t, dsn))
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	// Without the key, sealed rows would go unchecked and plans unsealed.
	if _, err := dst.CopyFrom(ctx, src, readFile, true); err == nil || !strings.Contains(err.Error(), "needs the key") {
		t.Fatalf("no key: %v", err)
	}
	dst.SetKey(key)

	// A dry run counts, then leaves the database empty.
	if _, err := dst.CopyFrom(ctx, src, readFile, false); err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if n, _ := dst.UserCount(ctx); n != 0 {
		t.Fatalf("a dry run kept %d users", n)
	}

	counts, err := dst.CopyFrom(ctx, src, readFile, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range counts {
		if c.From != c.To || c.To == 0 {
			t.Errorf("%+v", c)
		}
	}
	for _, table := range copyTables {
		if a, b := tableRows(t, src, table), tableRows(t, dst, table); !slices.Equal(a, b) {
			t.Errorf("%s:\nSQLite     %q\nPostgreSQL %q", table, a, b)
		}
	}
	if a, b := tableRows(t, src, "run_counts WHERE runs > 0"), tableRows(t, dst, "run_counts"); !slices.Equal(a, b) {
		t.Errorf("run_counts:\nSQLite     %q\nPostgreSQL %q", a, b)
	}

	if s, err := dst.Secrets(ctx, pid); err != nil || len(s) != 1 || string(s[0].Value) != "hunter2" {
		t.Errorf("credential: %+v %v", s, err)
	}
	if _, got, err := dst.EventRule(ctx, rule.ID); err != nil || !bytes.Equal(got, secret) {
		t.Errorf("event rule secret: %v", err)
	}
	if b, err := dst.RunFile(ctx, plan, "plan.bin"); err != nil || string(b) != "hunter2 in plan.bin" {
		t.Errorf("plan: %q %v", b, err)
	}
	if b, err := dst.RunFile(ctx, apply, "report.json"); err != nil || string(b) != "hunter2 in report.json" {
		t.Errorf("report: %q %v", b, err)
	}
	var raw []byte
	dst.db.QueryRow("SELECT data FROM run_files WHERE run_id = ?", plan).Scan(&raw)
	if bytes.Contains(raw, []byte("hunter2")) {
		t.Error("the plan was copied unsealed though there's a key")
	}
	if id, err := dst.CreateProject(ctx, Project{Name: "next"}); err != nil || id <= pid {
		t.Errorf("new project %d after %d: %v", id, pid, err)
	}
	if got := auditActions(t, dst); !strings.HasSuffix(got, "store copied from SQLite: 2 runs, 1 audit entries, 2 saved plans or reports") {
		t.Errorf("audit: %s", got)
	}

	// The audit log stays append-only.
	if _, err := dst.db.Exec("DELETE FROM audit"); err == nil {
		t.Error("the copied audit log can be deleted")
	}
	// A database with anything in it is refused.
	if _, err := dst.CopyFrom(ctx, src, readFile, true); err == nil || !strings.Contains(err.Error(), "isn't empty") {
		t.Errorf("copy into a used database: %v", err)
	}
}

// tableRows is every row of table, each as text, sorted, so the two
// databases compare whatever order they keep rows and columns in.
func tableRows(t *testing.T, s *Store, table string) []string {
	t.Helper()
	rows, err := s.db.Query("SELECT * FROM " + table)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	names, _ := rows.Columns()
	var out []string
	for rows.Next() {
		vals := make([]any, len(names))
		ptrs := make([]any, len(names))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		// By column name, as the two keep their columns in different orders.
		var row []string
		for i, v := range vals {
			if x, ok := v.([]byte); ok {
				v = string(x)
			}
			row = append(row, fmt.Sprintf("%s=%v", names[i], v))
		}
		slices.Sort(row)
		out = append(out, strings.Join(row, " "))
	}
	slices.Sort(out)
	// The copy adds its own entry to the audit log.
	if table == "audit" && s.db.pg {
		out = slices.DeleteFunc(out, func(r string) bool { return strings.Contains(r, "store copied from SQLite") })
	}
	return out
}

// Text PostgreSQL refuses, from a store written before text() guarded
// writes, is cleaned and counted rather than failing the copy; an empty
// blob stays empty; a dry run leaves the sequences where they were; and a
// database with only a lease in it is still refused.
func TestCopyCleans(t *testing.T) {
	dsn := os.Getenv("CONN3X_UI_TEST_POSTGRES")
	if dsn == "" {
		t.Skip("set CONN3X_UI_TEST_POSTGRES")
	}
	ctx := context.Background()
	src, err := Open(filepath.Join(t.TempDir(), "conn3x-ui.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	pid, _ := src.CreateProject(ctx, Project{Name: "web"})
	run, _ := src.CreateRun(ctx, pid, KindPlan, 0)
	for _, q := range []string{
		"UPDATE runs SET error = 'bad \xff byte' || char(0) WHERE id = ?",
		"INSERT INTO run_events VALUES (?, 1, X'')",
		"INSERT INTO audit (at, user_name, project_name, action, detail) VALUES ('', '', '', 'a', CAST(X'6E756C00' AS TEXT))",
	} {
		if _, err := src.db.Exec(q, run); err != nil {
			t.Fatal(err)
		}
	}
	none := func(int64, string) ([]byte, error) { return nil, os.ErrNotExist }

	dst, err := Open(pgSchema(t, dsn))
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if _, err := dst.CopyFrom(ctx, src, none, false); err != nil {
		t.Fatal(err)
	}
	if id, err := dst.CreateProject(ctx, Project{Name: "after a dry run"}); err != nil || id != 1 {
		t.Errorf("a dry run moved the sequence: %d %v", id, err)
	}
	if _, err := dst.CopyFrom(ctx, src, none, true); err == nil {
		t.Error("copied into a database with a project in it")
	}
	if err := dst.DeleteProject(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.Lease(ctx, "schedule", "a", time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.CopyFrom(ctx, src, none, true); err == nil || !strings.Contains(err.Error(), "leases") {
		t.Errorf("copied into a database with a lease in it: %v", err)
	}
	dst.db.Exec("DELETE FROM leases")

	counts, err := dst.CopyFrom(ctx, src, none, true)
	if err != nil {
		t.Fatal(err)
	}
	cleaned := map[string]int64{}
	for _, c := range counts {
		cleaned[c.Table] = c.Cleaned
	}
	if cleaned["runs"] != 1 || cleaned["audit"] != 1 || cleaned["projects"] != 0 {
		t.Errorf("cleaned: %v", cleaned)
	}
	if r, err := dst.Run(ctx, run); err != nil || r.Error != "bad \uFFFD byte" {
		t.Errorf("run error: %q %v", r.Error, err)
	}
	var line []byte
	if err := dst.db.QueryRow("SELECT line FROM run_events WHERE run_id = ?", run).Scan(&line); err != nil || len(line) != 0 {
		t.Errorf("empty line: %q %v", line, err)
	}
}
