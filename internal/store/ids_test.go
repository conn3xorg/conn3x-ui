// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Deleting the newest row of a table whose IDs show in links never frees
// its ID for the next row (conn3xorg/conn3x-ui#118).
func TestIDsNotReused(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	key := make([]byte, 32)
	rand.Read(key)
	if err := s.SetKey(key); err != nil {
		t.Fatal(err)
	}
	must := func(id int64, err error) int64 {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	later := func(table string, deleted, next int64) {
		t.Helper()
		if next <= deleted {
			t.Errorf("%s: the deleted %d's ID came back as %d", table, deleted, next)
		}
	}

	keep := must(s.CreateProject(ctx, Project{Name: "keep"}))
	gone := must(s.CreateProject(ctx, Project{Name: "gone"}))
	must(s.CreateRun(ctx, keep, KindPlan, 0))
	goneRun := must(s.CreateRun(ctx, gone, KindPlan, 0))
	if err := s.DeleteProject(ctx, gone); err != nil {
		t.Fatal(err)
	}
	next := must(s.CreateProject(ctx, Project{Name: "next"}))
	later("projects", gone, next)
	if _, err := s.Project(ctx, gone); !errors.Is(err, ErrNotFound) {
		t.Errorf("the deleted project's ID opens %v", err)
	}
	later("runs", goneRun, must(s.CreateRun(ctx, keep, KindPlan, 0)))
	if _, err := s.Run(ctx, goneRun); !errors.Is(err, ErrNotFound) {
		t.Errorf("the deleted run's ID opens %v", err)
	}

	r1, _, err := s.CreateEventRule(ctx, EventRule{ProjectID: keep, Name: "a"})
	if err != nil {
		t.Fatal(err)
	}
	r2, _, err := s.CreateEventRule(ctx, EventRule{ProjectID: keep, Name: "b"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteEventRule(ctx, keep, r2.ID); err != nil {
		t.Fatal(err)
	}
	r3, _, err := s.CreateEventRule(ctx, EventRule{ProjectID: keep, Name: "b"})
	if err != nil {
		t.Fatal(err)
	}
	later("event_rules", r2.ID, r3.ID)
	if r1.ID == r3.ID {
		t.Error("two rules share an ID")
	}

	alice := must(s.CreateUser(ctx, "alice", "pw"))
	bob := must(s.CreateUser(ctx, "bob", "pw"))
	// The UI never deletes a user, but the table is safe if one is.
	if _, err := s.db.ExecContext(ctx, "DELETE FROM users WHERE id = ?", bob); err != nil {
		t.Fatal(err)
	}
	later("users", bob, must(s.CreateUser(ctx, "carol", "pw")))

	tokenID := func(name string) int64 {
		t.Helper()
		if _, err := s.CreateAPIToken(ctx, alice, name, 1, "read", 0); err != nil {
			t.Fatal(err)
		}
		toks, err := s.APITokens(ctx, alice)
		if err != nil {
			t.Fatal(err)
		}
		for _, tok := range toks {
			if tok.Name == name {
				return tok.ID
			}
		}
		t.Fatalf("no token %s", name)
		return 0
	}
	tokenID("one")
	two := tokenID("two")
	if _, err := s.DeleteAPIToken(ctx, alice, two); err != nil {
		t.Fatal(err)
	}
	later("api_tokens", two, tokenID("three"))
}

// The migration that adds AUTOINCREMENT keeps every row, ID, index,
// trigger and foreign key of a store made before it, and starts each
// table's IDs past any the rows or the audit log have seen.
func TestAutoincrementMigration(t *testing.T) {
	const before = 26
	path := openAt(t, before, `
		INSERT INTO users (id, name, password_hash, created_at, admin, oidc_issuer, oidc_subject) VALUES
			(1, 'admin', 'h', 't', 1, NULL, NULL), (2, 'sso', '', 't', 0, 'https://idp', 'sub-1');
		INSERT INTO sessions VALUES ('s1', 2, 'c', 't');
		INSERT INTO projects (id, name, git_url, git_ref, path, conn3x_path, env, created_at, updated_at, schedule, plan_vars) VALUES
			(1, 'web', 'u', 'main', '.', 'conn3x', 'A=1', 't', 't', '@hourly', 'region'),
			(2, 'db', 'u', 'main', '.', 'conn3x', '', 't', 't', '', '');
		INSERT INTO event_rules (id, project_id, name, secret, created_at, payload, signature) VALUES (1, 1, 'disk', x'00', 't', 'json', 'github'), (2, 2, 'mem', x'01', 't', 'alertmanager', 'conn3x');
		INSERT INTO event_deliveries VALUES (1, 'd1', 't');
		INSERT INTO runs (id, project_id, kind, status, created_by, created_at, started_at, finished_at) VALUES
			(1, 1, 'plan', 'succeeded', 1, 't', '2026-12-01T10:00:00Z', '2026-12-01T10:00:09Z'),
			(2, 2, 'drift', 'running', NULL, 't', '2026-12-01T10:00:00Z', NULL);
		INSERT INTO runs (id, project_id, kind, status, created_by, created_at, plan_run_id, approved_by, event_rule_id, event_rule_name) VALUES
			(3, 1, 'apply', 'queued', 1, 't', 1, 1, 1, 'disk');
		INSERT INTO run_events VALUES (1, 1, x'6869');
		INSERT INTO run_hosts VALUES (1, 'web1', 'changed');
		INSERT INTO credentials VALUES (1, 'TOKEN', 'env', x'00', 't');
		INSERT INTO roles VALUES (2, 2, 'admin', 0);
		INSERT INTO step_results (run_id, project_id, host, step, item, kind, action, outcome, elapsed, at) VALUES (1, 1, 'web1', 's', 'i', 'k', 'a', 'ok', 0.5, 't');
		INSERT INTO host_facts VALUES (1, 'web1', 'src', '{}', 1, 't');
		INSERT INTO api_tokens (id, user_id, name, hash, created_at, expires_at, scope, project_id) VALUES (1, 1, 'ci', 'h1', 't', 't', 'run', 1), (2, 2, 'ro', 'h2', 't', 't', 'read', NULL);
		-- What the audit log saw of rows deleted before the upgrade: user 7,
		-- project 9, runs 12 and 15. And details nobody's ID is in.
		INSERT INTO audit (at, user_id, user_name, project_id, project_name, action, detail) VALUES
			('t', 7, 'gone', 9, 'gone', 'plan', 'run 12 with ["TF_VAR_x=1"]'),
			('t', 0, 'event rule r', 9, 'gone', 'event run', 'drift check 15, mode report'),
			('t', 0, 'x', 0, '', 'sign-in failed', 'run 999999');
	`)
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	want := snapshot(t, raw)
	raw.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got := snapshot(t, s.db.DB)
	for name, w := range want {
		if got[name] != w {
			t.Errorf("%s changed:\nbefore %s\nafter  %s", name, w, got[name])
		}
	}
	for name := range got {
		if _, ok := want[name]; !ok && !strings.HasPrefix(name, "rows sqlite_sequence") {
			t.Errorf("new after the migration: %s", name)
		}
	}
	var fkOn int
	if err := s.db.QueryRow("PRAGMA foreign_keys").Scan(&fkOn); err != nil || fkOn != 1 {
		t.Errorf("foreign keys left off: %d %v", fkOn, err)
	}
	if rows, err := s.db.Query("PRAGMA foreign_key_check"); err != nil {
		t.Fatal(err)
	} else {
		if rows.Next() {
			t.Error("foreign_key_check found a dangling row")
		}
		rows.Close()
	}
	for table, wantSQL := range map[string]string{"users": "AUTOINCREMENT", "projects": "AUTOINCREMENT", "runs": "AUTOINCREMENT", "event_rules": "AUTOINCREMENT", "api_tokens": "AUTOINCREMENT"} {
		var got string
		s.db.QueryRow("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", table).Scan(&got)
		if !strings.Contains(got, wantSQL) {
			t.Errorf("%s: %s", table, got)
		}
	}

	ctx := context.Background()
	// Past the audit log's highest, not the rows', and the sign-in detail
	// someone typed doesn't count.
	for _, c := range []struct {
		table string
		want  int64
		make  func() (int64, error)
	}{
		{"users", 8, func() (int64, error) { return s.CreateUser(ctx, "new", "pw") }},
		{"projects", 10, func() (int64, error) { return s.CreateProject(ctx, Project{Name: "new"}) }},
		{"runs", 16, func() (int64, error) { return s.CreateRun(ctx, 1, KindPlan, 0) }},
		{"event_rules", 3, func() (int64, error) {
			var id int64
			err := s.db.QueryRow("INSERT INTO event_rules (project_id, name, secret, created_at) VALUES (1, 'new', x'00', 't') RETURNING id").Scan(&id)
			return id, err
		}},
		{"api_tokens", 3, func() (int64, error) {
			var id int64
			err := s.db.QueryRow("INSERT INTO api_tokens (user_id, name, hash, created_at, expires_at) VALUES (1, 'new', 'h3', 't', 't') RETURNING id").Scan(&id)
			return id, err
		}},
	} {
		if id, err := c.make(); err != nil || id != c.want {
			t.Errorf("%s: next ID %d, want %d: %v", c.table, id, c.want, err)
		}
	}
	// The cascades still work on the rebuilt tables.
	if err := s.DeleteProject(ctx, 1); err != nil {
		t.Fatal(err)
	}
	var n int
	s.db.QueryRow("SELECT (SELECT COUNT(*) FROM runs WHERE project_id = 1) + (SELECT COUNT(*) FROM credentials WHERE project_id = 1) + (SELECT COUNT(*) FROM event_rules WHERE project_id = 1) + (SELECT COUNT(*) FROM api_tokens WHERE project_id = 1) + (SELECT COUNT(*) FROM run_events)").Scan(&n)
	if n != 0 {
		t.Errorf("deleting project 1 left %d rows that pointed at it", n)
	}
	if runs, err := s.RunCounts(ctx); err != nil || len(runs) == 0 {
		t.Errorf("run_counts: %+v %v", runs, err)
	}
}

// A store whose migration finds a dangling reference it can't keep
// doesn't open, is left as it was, and the commands the error gives,
// run as a shell would, delete the row and its children. The path has a
// quote in it, so the command must quote it right.
func TestMigrationDanglingRequired(t *testing.T) {
	path := quotedPath(t, openAt(t, 26, "INSERT INTO runs (id, project_id, kind, status, created_at) VALUES (1, 42, 'plan', 'queued', 't'); INSERT INTO run_events VALUES (1, 1, x'00');"))
	_, err := Open(path)
	if err == nil {
		t.Fatal("opened")
	}
	for _, want := range []string{"migration 27: a runs row (rowid = 1) has a project_id that points at a projects row", "still at version 26", "back up " + path, "sqlite3 3.38 or later"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("no %q in: %v", want, err)
		}
	}
	if v, tableSQL := version(t, path, "runs"); v != 26 || strings.Contains(tableSQL, "AUTOINCREMENT") {
		t.Errorf("version %d, runs %s", v, tableSQL)
	}
	if fix := follow(t, path, err); fix != "PRAGMA foreign_keys = ON; DELETE FROM runs WHERE rowid = 1;" {
		t.Errorf("fix %q", fix)
	}
	// run_counts, which has no rowid, still names project 42; the error
	// then deletes by the foreign key.
	_, err = Open(path)
	if fix := follow(t, path, err); fix != "PRAGMA foreign_keys = ON; DELETE FROM run_counts WHERE project_id NOT IN (SELECT id FROM projects);" {
		t.Errorf("second fix %q", fix)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatalf("after the fixes: %v", err)
	}
	defer s.Close()
	var n int
	s.db.QueryRow("SELECT (SELECT COUNT(*) FROM runs) + (SELECT COUNT(*) FROM run_events)").Scan(&n)
	if n != 0 {
		t.Errorf("%d rows left", n)
	}
}

// A dangling reference that may be NULL is cleared, not deleted with its
// row: a run whose user is gone keeps its log and results.
func TestMigrationDanglingNullable(t *testing.T) {
	path := openAt(t, 26, `INSERT INTO projects (id, name, git_url, git_ref, path, conn3x_path, env, created_at, updated_at) VALUES (1, 'p', '', '', '', '', '', '', '');
		INSERT INTO runs (id, project_id, kind, status, created_by, created_at) VALUES (1, 1, 'plan', 'succeeded', 99, 't');
		INSERT INTO run_events VALUES (1, 1, x'00');
		INSERT INTO step_results (run_id, project_id, host, step, item, kind, action, outcome, elapsed, at) VALUES (1, 1, 'h', 's', 'i', 'k', 'a', 'ok', 0, 't');`)
	_, err := Open(path)
	if fix := follow(t, path, err); fix != "UPDATE runs SET created_by = NULL WHERE rowid = 1;" {
		t.Fatalf("fix %q", fix)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatalf("after the fix: %v", err)
	}
	defer s.Close()
	var by sql.NullInt64
	var events, results int
	if err := s.db.QueryRow("SELECT created_by, (SELECT COUNT(*) FROM run_events), (SELECT COUNT(*) FROM step_results) FROM runs WHERE id = 1").Scan(&by, &events, &results); err != nil || by.Valid || events != 1 || results != 1 {
		t.Errorf("run: by %v, %d events, %d results: %v", by, events, results, err)
	}
}

// A run token whose project is gone is deleted, not cleared: a NULL
// project_id would make it a token for every project.
func TestMigrationDanglingScopedToken(t *testing.T) {
	path := openAt(t, 26, `INSERT INTO users (id, name, password_hash, created_at) VALUES (1, 'u', '', 't');
		INSERT INTO api_tokens (id, user_id, name, hash, created_at, expires_at, scope, project_id) VALUES (1, 1, 'ci', 'h', 't', 't', 'run', 99);`)
	_, err := Open(path)
	if fix := follow(t, path, err); fix != "PRAGMA foreign_keys = ON; DELETE FROM api_tokens WHERE rowid = 1;" {
		t.Fatalf("fix %q", fix)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatalf("after the fix: %v", err)
	}
	defer s.Close()
	var n int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM api_tokens").Scan(&n); err != nil || n != 0 {
		t.Errorf("%d tokens left: %v", n, err)
	}
}

// Every foreign key in the schema gets the advice it should: cleared only
// where deleting the parent sets it to NULL, deleted everywhere else. A
// new foreign key fails this until it's added here.
func TestDanglingFixEveryForeignKey(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "ui.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cleared := map[string]bool{"runs.created_by": true, "runs.plan_run_id": true, "runs.approved_by": true, "runs.event_rule_id": true, "host_facts.run_id": true}
	deleted := map[string]bool{"api_tokens.project_id": true, "api_tokens.user_id": true, "credentials.project_id": true, "event_deliveries.rule_id": true,
		"event_rules.project_id": true, "host_facts.project_id": true, "roles.project_id": true, "roles.user_id": true, "run_counts.project_id": true,
		"run_events.run_id": true, "run_hosts.run_id": true, "runs.project_id": true, "sessions.user_id": true, "step_results.project_id": true, "step_results.run_id": true}
	rows, err := s.db.Query(`SELECT m.name, k."from", k.on_delete, c."notnull" FROM sqlite_master m, pragma_foreign_key_list(m.name) k JOIN pragma_table_info(m.name) c ON c.name = k."from" WHERE m.type = 'table'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		var table, from, onDelete string
		var notNull bool
		if err := rows.Scan(&table, &from, &onDelete, &notNull); err != nil {
			t.Fatal(err)
		}
		key := table + "." + from
		fix := danglingFix(table, from, "rowid = 1", onDelete, notNull)
		switch {
		case cleared[key] && fix != fmt.Sprintf("UPDATE %s SET %s = NULL WHERE rowid = 1;", table, from),
			deleted[key] && fix != fmt.Sprintf("PRAGMA foreign_keys = ON; DELETE FROM %s WHERE rowid = 1;", table):
			t.Errorf("%s (on delete %s): %s", key, onDelete, fix)
		case !cleared[key] && !deleted[key]:
			t.Errorf("%s (on delete %s) is new: say here what its advice should be", key, onDelete)
		}
		seen++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if seen != len(cleared)+len(deleted) {
		t.Errorf("%d foreign keys, want %d", seen, len(cleared)+len(deleted))
	}
	// And the kinds the schema doesn't have yet fail closed.
	for _, c := range []struct {
		onDelete string
		notNull  bool
	}{{"SET NULL", true}, {"RESTRICT", false}, {"NO ACTION", false}, {"SET DEFAULT", false}, {"CASCADE", false}, {"", false}, {"set null", false}} {
		if fix := danglingFix("t", "c", "rowid = 1", c.onDelete, c.notNull); fix != "PRAGMA foreign_keys = ON; DELETE FROM t WHERE rowid = 1;" {
			t.Errorf("on delete %q, not null %v: %s", c.onDelete, c.notNull, fix)
		}
	}
}

// A migration statement that fails rolls back, and the store stays at 26.
func TestMigrationStatementFails(t *testing.T) {
	path := openAt(t, 26, "CREATE TABLE new_users (x);")
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "migration 27") || !strings.Contains(err.Error(), "new_users") {
		t.Fatalf("opened: %v", err)
	}
	if v, tableSQL := version(t, path, "users"); v != 26 || strings.Contains(tableSQL, "AUTOINCREMENT") {
		t.Errorf("version %d, users %s", v, tableSQL)
	}
}

// quotedPath moves the store at path into a directory with a quote in its
// name.
func quotedPath(t *testing.T, path string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "it's here")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	to := filepath.Join(dir, "ui.db")
	if err := os.Rename(path, to); err != nil {
		t.Fatal(err)
	}
	return to
}

// version is the store's schema version and table's SQL.
func version(t *testing.T, path, table string) (int, string) {
	t.Helper()
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var v int
	var tableSQL string
	if err := raw.QueryRow("SELECT (SELECT user_version FROM pragma_user_version), sql FROM sqlite_master WHERE name = ?", table).Scan(&v, &tableSQL); err != nil {
		t.Fatal(err)
	}
	return v, tableSQL
}

var fixRE = regexp.MustCompile(`: (sqlite3 .*) and start the UI again`)

// follow runs the sqlite3 command err gives through sh, with sqlite3 a
// function that prints its arguments, checks the file is path, runs the
// SQL on it, and returns the SQL.
func follow(t *testing.T, path string, err error) string {
	t.Helper()
	if err == nil {
		t.Fatal("opened")
	}
	m := fixRE.FindStringSubmatch(err.Error())
	if m == nil {
		t.Fatalf("no command in: %v", err)
	}
	out, cerr := exec.Command("sh", "-c", `sqlite3() { printf '%s\n%s' "$1" "$2"; }; `+m[1]).Output()
	if cerr != nil {
		t.Fatalf("%s: %v", m[1], cerr)
	}
	file, fix, _ := strings.Cut(string(out), "\n")
	if file != path {
		t.Fatalf("the command names %q, not %q", file, path)
	}
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(fix); err != nil {
		t.Fatalf("%s: %v", fix, err)
	}
	return fix
}

var checkRE = regexp.MustCompile(`CHECK \([^)]*\)\)?`)

// snapshot is every table's rows, by rowid, and its columns, foreign
// keys, indexes, CHECKs and triggers, as text keyed by what each is.
func snapshot(t *testing.T, db *sql.DB) map[string]string {
	t.Helper()
	out := map[string]string{}
	query := func(q string) string {
		t.Helper()
		rows, err := db.Query(q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		defer rows.Close()
		cols, _ := rows.Columns()
		var b strings.Builder
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			for i, v := range vals {
				if b, ok := v.([]byte); ok {
					vals[i] = string(b)
				}
				if cols[i] == "name" && strings.HasPrefix(fmt.Sprint(v), "sqlite_autoindex_") {
					vals[i] = "autoindex" // named after the table it was made in
				}
			}
			fmt.Fprintln(&b, vals...)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	tables := strings.Fields(query("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"))
	for _, table := range tables {
		order := " ORDER BY rowid"
		if table == "run_counts" {
			order = ""
		}
		out["rows "+table] = query("SELECT * FROM " + table + order)
		if strings.HasPrefix(table, "sqlite_") {
			continue
		}
		out["columns "+table] = query("PRAGMA table_xinfo(" + table + ")")
		out["foreign keys "+table] = query("PRAGMA foreign_key_list(" + table + ")")
		var tableSQL string
		db.QueryRow("SELECT sql FROM sqlite_master WHERE name = ?", table).Scan(&tableSQL)
		out["checks "+table] = strings.Join(checkRE.FindAllString(tableSQL, -1), "; ")
		// AS idx, so query keeps each autoindex's own name.
		for _, idx := range strings.Split(strings.TrimSpace(query("SELECT name AS idx FROM pragma_index_list('"+table+"') ORDER BY name")), "\n") {
			if idx == "" {
				continue
			}
			key := "index " + table + " " + idx
			if strings.HasPrefix(idx, "sqlite_autoindex_") {
				key = "index " + table + " autoindex " + query("SELECT group_concat(name) FROM pragma_index_info('"+idx+"')")
			}
			out[key] = query("SELECT \"unique\", origin, partial FROM pragma_index_list('"+table+"') WHERE name = '"+idx+"'") +
				query("SELECT * FROM pragma_index_xinfo('"+idx+"')") +
				query("SELECT sql FROM sqlite_master WHERE name = '"+idx+"'")
		}
	}
	for _, trig := range strings.Fields(query("SELECT name FROM sqlite_master WHERE type = 'trigger' ORDER BY name")) {
		out["trigger "+trig] = strings.Join(strings.Fields(query("SELECT tbl_name, sql FROM sqlite_master WHERE name = '"+trig+"'")), " ")
	}
	return out
}

// Each kind of audit entry that names a run moves the run sequence past
// it, and one whose detail anyone could type doesn't.
func TestAutoincrementSeedsFromAudit(t *testing.T) {
	for _, c := range []struct {
		action, detail string
		want           int64
	}{
		{"plan", "run 12 with [\"TF_VAR_x=1\"]", 13},
		{"apply", "run 12, of plan 11", 13},
		{"drift check", "run 12", 13},
		{"cancel", "run 12", 13},
		{"stop now", "run 12", 13},
		{"event run", "drift check 12, mode report", 13},
		{"sign-in failed", "run 12", 1},
		{"project edit", "drift check 12", 1},
		{"plan", "run 9223372036854775807", 1},
		{"event run", "drift check 9007199254740993, mode report", 1},
		{"drift check", "run 9007199254740992", 1},
		{"drift check", "run 9007199254740991", 9007199254740992},
	} {
		path := openAt(t, 26, fmt.Sprintf(`INSERT INTO projects (id, name, git_url, git_ref, path, conn3x_path, env, created_at, updated_at) VALUES (1, 'p', '', '', '', '', '', '', '');
			INSERT INTO audit (at, user_name, project_name, action, detail) VALUES ('t', '', '', '%s', '%s');`, c.action, c.detail))
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if id, err := s.CreateRun(context.Background(), 1, KindPlan, 0); err != nil || id != c.want {
			t.Errorf("%s %q: next run %d, want %d: %v", c.action, c.detail, id, c.want, err)
		}
		s.Close()
	}
}

// A copy into PostgreSQL carries on past the IDs SQLite gave out, not
// only past the rows still there.
func TestCopyKeepsFreedIDs(t *testing.T) {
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
	keep, _ := src.CreateProject(ctx, Project{Name: "keep"})
	gone, _ := src.CreateProject(ctx, Project{Name: "gone"})
	goneRun, _ := src.CreateRun(ctx, gone, KindPlan, 0)
	if err := src.DeleteProject(ctx, gone); err != nil {
		t.Fatal(err)
	}
	dst, err := Open(pgSchema(t, dsn))
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if _, err := dst.CopyFrom(ctx, src, func(int64, string) ([]byte, error) { return nil, os.ErrNotExist }, true); err != nil {
		t.Fatal(err)
	}
	if id, err := dst.CreateProject(ctx, Project{Name: "next"}); err != nil || id <= gone {
		t.Errorf("project %d after the deleted %d: %v", id, gone, err)
	}
	if id, err := dst.CreateRun(ctx, keep, KindPlan, 0); err != nil || id <= goneRun {
		t.Errorf("run %d after the deleted %d: %v", id, goneRun, err)
	}
}

// An audit user or project ID of 2^53 or more isn't one the store gave out, so
// it doesn't use up the sequence.
func TestAutoincrementSeedSkipsHuge(t *testing.T) {
	s, err := Open(openAt(t, 26, "INSERT INTO audit (at, user_id, user_name, project_id, project_name, action, detail) VALUES ('t', 9223372036854775807, '', 9007199254740993, '', 'a', ''), ('t', 9007199254740992, '', 9007199254740992, '', 'a', ''), ('t', 5, '', 6, '', 'a', '');"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	if id, err := s.CreateProject(ctx, Project{Name: "p"}); err != nil || id != 7 {
		t.Errorf("project %d: %v", id, err)
	}
	if id, err := s.CreateUser(ctx, "u", "pw"); err != nil || id != 6 {
		t.Errorf("user %d: %v", id, err)
	}
}
