// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// open is a new, empty store: SQLite, or with CONN3X_UI_TEST_POSTGRES set
// to a postgres:// URL, a schema of its own in that database.
func open(t *testing.T) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ui.db")
	if u := os.Getenv("CONN3X_UI_TEST_POSTGRES"); u != "" {
		path = pgSchema(t, u)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// pgSchema makes a schema in the database at dsn, dropped when the test
// ends, and returns dsn with that schema as its search_path.
func pgSchema(t *testing.T, dsn string) string {
	t.Helper()
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := "test_" + Token(8)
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

func TestProjects(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	id, err := s.CreateProject(ctx, Project{Name: "web", GitURL: "https://example.com/r.git", GitRef: "main", Path: ".", Conn3xPath: "conn3x", Env: "A=1\n\nB=2\n"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.Project(ctx, id)
	if err != nil || p.Name != "web" || len(p.EnvList()) != 2 || p.EnvList()[1] != "B=2" {
		t.Fatalf("%+v %v", p, err)
	}
	p.Name = "web2"
	if err := s.UpdateProject(ctx, p); err != nil {
		t.Fatal(err)
	}
	all, err := s.Projects(ctx)
	if err != nil || len(all) != 1 || all[0].Name != "web2" {
		t.Fatalf("%+v %v", all, err)
	}
	if _, err := s.CreateProject(ctx, Project{Name: "web2"}); err == nil {
		t.Error("duplicate name accepted")
	}
	if err := s.DeleteProject(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Project(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("after delete: %v", err)
	}
	if err := s.UpdateProject(ctx, p); !errors.Is(err, ErrNotFound) {
		t.Errorf("update missing: %v", err)
	}
}

func TestRunsAndEvents(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	pid, _ := s.CreateProject(ctx, Project{Name: "p"})
	uid, _ := s.CreateUser(ctx, "admin", "pw")
	id, err := s.CreateRun(ctx, pid, "plan", uid)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := s.Run(ctx, id)
	if r.Status != StatusQueued || r.Finished() || r.CreatedBy.Int64 != uid {
		t.Fatalf("%+v", r)
	}
	s.StartRun(ctx, id)
	s.SetRunCommit(ctx, id, "abc")
	s.SetRunVersion(ctx, id, "0.21.0")
	for _, l := range []string{`{"type":"version"}`, `{"type":"change_summary"}`} {
		if _, err := s.AppendEvent(ctx, id, []byte(l)); err != nil {
			t.Fatal(err)
		}
	}
	s.FinishRun(ctx, id, StatusFailed, "boom")
	r, _ = s.Run(ctx, id)
	if !r.Finished() || r.CommitSHA != "abc" || r.Conn3xVersion != "0.21.0" || r.Error != "boom" || !r.StartedAt.Valid || !r.FinishedAt.Valid {
		t.Fatalf("%+v", r)
	}
	lines, last, err := s.Events(ctx, id)
	if err != nil || last != 2 || len(lines) != 2 || string(lines[1]) != `{"type":"change_summary"}` {
		t.Fatalf("%q %d %v", lines, last, err)
	}
	runs, _ := s.Runs(ctx, pid)
	if len(runs) != 1 {
		t.Fatalf("%+v", runs)
	}
	// Deleting the project takes its runs and events with it.
	s.DeleteProject(ctx, pid)
	if _, err := s.Run(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("run outlived project: %v", err)
	}
}

// Many approvers at once start one apply of a plan, and a run's lines
// written at once each get their own seq, on either database.
func TestConcurrentWrites(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	pid, _ := s.CreateProject(ctx, Project{Name: "p"})
	plan, _ := s.CreateRun(ctx, pid, KindPlan, 0)
	s.FinishRun(ctx, plan, StatusSucceeded, "")
	var wg sync.WaitGroup
	var applied, appended atomic.Int64
	for range 8 {
		wg.Go(func() {
			if _, err := s.CreateApply(ctx, plan, 0); err == nil {
				applied.Add(1)
			} else if !errors.Is(err, ErrNotApplicable) {
				t.Error(err)
			}
			for range 10 {
				if _, err := s.AppendEvent(ctx, plan, []byte("{}")); err != nil {
					t.Error(err)
					return
				}
				appended.Add(1)
			}
		})
	}
	wg.Wait()
	if applied.Load() != 1 {
		t.Errorf("%d applies of one plan", applied.Load())
	}
	if lines, last, err := s.Events(ctx, plan); err != nil || len(lines) != 80 || last != 80 || appended.Load() != 80 {
		t.Errorf("%d lines, last %d, %d appended: %v", len(lines), last, appended.Load(), err)
	}
}

func TestApplyRuns(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	pid, _ := s.CreateProject(ctx, Project{Name: "p"})
	uid, _ := s.CreateUser(ctx, "admin", "pw")
	plan, _ := s.CreateRun(ctx, pid, KindPlan, uid)
	if ok, _ := s.Applicable(ctx, plan); ok {
		t.Error("a queued plan is applicable")
	}
	if _, err := s.CreateApply(ctx, plan, uid); !errors.Is(err, ErrNotApplicable) {
		t.Errorf("apply of a queued plan: %v", err)
	}
	s.FinishRun(ctx, plan, StatusSucceeded, "")
	if ok, err := s.Applicable(ctx, plan); !ok || err != nil {
		t.Errorf("succeeded plan not applicable: %v", err)
	}
	id, err := s.CreateApply(ctx, plan, uid)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := s.Run(ctx, id)
	if r.Kind != KindApply || r.Status != StatusQueued || r.ProjectID != pid || r.PlanRunID.Int64 != plan || r.ApprovedBy.Int64 != uid || r.ApprovedByName.String != "admin" || !r.ApprovedAt.Valid || r.CreatedBy.Int64 != uid {
		t.Fatalf("%+v", r)
	}
	if _, err := s.CreateApply(ctx, plan, uid); !errors.Is(err, ErrNotApplicable) {
		t.Errorf("second apply: %v", err)
	}
	if ok, _ := s.Applicable(ctx, plan); ok {
		t.Error("an applied plan is applicable")
	}
	if _, err := s.CreateApply(ctx, id, uid); !errors.Is(err, ErrNotApplicable) {
		t.Errorf("apply of an apply: %v", err)
	}
	plan2, _ := s.CreateRun(ctx, pid, KindPlan, uid)
	s.FinishRun(ctx, plan2, StatusSucceeded, "")
	s.CreateRun(ctx, pid, KindPlan, uid) // newer, still queued
	if ok, _ := s.Applicable(ctx, plan2); ok {
		t.Error("a superseded plan is applicable")
	}
	s.FinishRun(ctx, id, StatusCancelled, "")
	if r, _ = s.Run(ctx, id); !r.Finished() || r.Status != StatusCancelled {
		t.Errorf("%+v", r)
	}
	if runs, _ := s.Runs(ctx, pid); len(runs) != 4 || runs[0].Kind != KindPlan || runs[2].Kind != KindApply {
		t.Errorf("%+v", runs)
	}
}

func TestHistory(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	web, _ := s.CreateProject(ctx, Project{Name: "web"})
	db, _ := s.CreateProject(ctx, Project{Name: "db"})
	uid, _ := s.CreateUser(ctx, "admin", "pw")
	r1, _ := s.CreateRun(ctx, web, KindPlan, uid)
	r2, _ := s.CreateRun(ctx, db, KindPlan, uid)
	r3, _ := s.CreateRun(ctx, web, KindPlan, uid)
	s.FinishRun(ctx, r1, StatusSucceeded, "")
	s.FinishRun(ctx, r2, StatusFailed, "boom")
	s.SetRunHosts(ctx, r1, map[string]string{"web1": "changes", "web2": "changes"})
	s.SetRunHosts(ctx, r3, map[string]string{"web1": "failed"})
	s.SetRunHosts(ctx, r3, map[string]string{"web1": "ok"}) // replaces
	ids := func(f Filter, limit, offset int) []int64 {
		t.Helper()
		runs, err := s.History(ctx, f, limit, offset)
		if err != nil {
			t.Fatal(err)
		}
		var out []int64
		for _, r := range runs {
			out = append(out, r.ID)
		}
		return out
	}
	for _, c := range []struct {
		f             Filter
		limit, offset int
		want          []int64
	}{
		{Filter{}, 10, 0, []int64{r3, r2, r1}},
		{Filter{}, 2, 1, []int64{r2, r1}},
		{Filter{ProjectID: web}, 10, 0, []int64{r3, r1}},
		{Filter{Status: StatusFailed}, 10, 0, []int64{r2}},
		{Filter{Host: "web1"}, 10, 0, []int64{r3, r1}},
		{Filter{Host: "web2", ProjectID: web, Status: StatusSucceeded}, 10, 0, []int64{r1}},
		{Filter{Host: "web3"}, 10, 0, nil},
	} {
		if got := ids(c.f, c.limit, c.offset); fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("%+v %d %d: %v, want %v", c.f, c.limit, c.offset, got, c.want)
		}
	}
	runs, _ := s.History(ctx, Filter{Host: "web1"}, 10, 0)
	if runs[0].HostOutcome != "ok" || runs[1].HostOutcome != "changes" || runs[0].ProjectName != "web" || runs[0].CreatedByName.String != "admin" {
		t.Errorf("%+v", runs)
	}
}

func TestSessions(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	if _, err := s.CreateUser(ctx, "admin", "secret"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Login(ctx, "admin", "wrong", time.Hour); !errors.Is(err, ErrNotFound) {
		t.Errorf("wrong password: %v", err)
	}
	if _, _, err := s.Login(ctx, "nobody", "secret", time.Hour); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing user: %v", err)
	}
	tok, csrf, err := s.Login(ctx, "admin", "secret", time.Hour)
	if err != nil || len(tok) != 64 || len(csrf) != 64 {
		t.Fatal(tok, csrf, err)
	}
	u, c, err := s.Session(ctx, tok)
	if err != nil || u.Name != "admin" || c != csrf {
		t.Fatal(u, c, err)
	}
	if _, _, err := s.Session(ctx, "bad"); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	expired, _, _ := s.Login(ctx, "admin", "secret", -time.Second)
	if _, _, err := s.Session(ctx, expired); !errors.Is(err, ErrNotFound) {
		t.Error("expired session accepted")
	}
	s.Logout(ctx, tok)
	if _, _, err := s.Session(ctx, tok); !errors.Is(err, ErrNotFound) {
		t.Error("session outlived logout")
	}
}

func TestCredentials(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	pid, _ := s.CreateProject(ctx, Project{Name: "p"})
	other, _ := s.CreateProject(ctx, Project{Name: "q"})
	if err := s.SetCredential(ctx, pid, "token", CredEnv, []byte("x")); !errors.Is(err, ErrNoKey) {
		t.Errorf("set without a key: %v", err)
	}
	if err := s.SetKey([]byte("short")); err == nil {
		t.Error("short key accepted")
	}
	key := make([]byte, 32)
	rand.Read(key)
	if err := s.SetKey(key); err != nil {
		t.Fatal(err)
	}
	s.SetCredential(ctx, pid, "ssh_key", CredFile, []byte("old key\n"))
	s.SetCredential(ctx, pid, "SSH_KEY", CredFile, []byte("key one\n")) // same name, other case: replaces
	s.SetCredential(ctx, pid, "TOKEN", CredEnv, []byte("tok-1"))
	s.SetCredential(ctx, other, "TOKEN", CredEnv, []byte("tok-2"))

	creds, err := s.Credentials(ctx, pid)
	if err != nil || len(creds) != 2 || creds[0].Name != "SSH_KEY" || creds[0].Kind != CredFile || creds[0].SetAt == "" {
		t.Fatalf("%+v %v", creds, err)
	}
	secrets, err := s.Secrets(ctx, pid)
	if err != nil || len(secrets) != 2 || string(secrets[0].Value) != "key one\n" || string(secrets[1].Value) != "tok-1" {
		t.Fatalf("%+v %v", secrets, err)
	}
	var raw []byte
	s.db.QueryRow("SELECT value FROM credentials WHERE project_id=? AND name='TOKEN'", pid).Scan(&raw)
	if bytes.Contains(raw, []byte("tok-1")) {
		t.Error("value stored in plain text")
	}

	// A value moved to another project's row doesn't open there.
	s.db.Exec("UPDATE credentials SET value=? WHERE project_id=? AND name='TOKEN'", raw, other)
	if _, err := s.Secrets(ctx, other); err == nil || strings.Contains(err.Error(), "tok") {
		t.Errorf("swapped value: %v", err)
	}
	s.DeleteCredential(ctx, other, "token")

	// Nor does anything under a different key, and no key at all says how
	// to make one.
	rand.Read(key)
	s.SetKey(key)
	if _, err := s.Secrets(ctx, pid); err == nil || !strings.Contains(err.Error(), "different key") {
		t.Errorf("wrong key: %v", err)
	}
	s.aead = nil
	if _, err := s.Secrets(ctx, pid); !errors.Is(err, ErrNoKey) || !strings.Contains(err.Error(), "openssl rand -base64 32") {
		t.Errorf("no key: %v", err)
	}
	if secrets, err := s.Secrets(ctx, other); err != nil || len(secrets) != 0 {
		t.Errorf("a project without credentials needs no key: %v", err)
	}

	if err := s.DeleteCredential(ctx, pid, "token"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteCredential(ctx, pid, "token"); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete missing: %v", err)
	}
	s.DeleteProject(ctx, pid)
	if creds, _ := s.Credentials(ctx, pid); len(creds) != 0 {
		t.Errorf("credentials outlived their project: %+v", creds)
	}
}

func TestMigrateTwice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ui.db")
	for range 2 {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
	}
}

func TestDriftChecks(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	pid, _ := s.CreateProject(ctx, Project{Name: "web", Schedule: "6h", WebhookURL: "https://hooks.example.com:8443/T000/SECRET"})
	p, err := s.Project(ctx, pid)
	if err != nil || p.Schedule != "6h" || p.WebhookURL != "https://hooks.example.com:8443/T000/SECRET" || p.WebhookHost() != "hooks.example.com:8443" {
		t.Fatalf("%+v %v", p, err)
	}
	p.Schedule, p.WebhookURL = "0 3 * * *", ""
	s.UpdateProject(ctx, p)
	if p, _ = s.Project(ctx, pid); p.Schedule != "0 3 * * *" || p.WebhookURL != "" || p.WebhookHost() != "" {
		t.Errorf("%+v", p)
	}

	if _, err := s.LastRun(ctx, pid, KindDrift); !errors.Is(err, ErrNotFound) {
		t.Errorf("no drift check yet: %v", err)
	}
	uid, _ := s.CreateUser(ctx, "admin", "pw")
	plan, _ := s.CreateRun(ctx, pid, KindPlan, uid)
	d1, err := s.CreateRun(ctx, pid, KindDrift, 0) // the schedule, nobody's
	if err != nil {
		t.Fatal(err)
	}
	d2, _ := s.CreateRun(ctx, pid, KindDrift, 0)
	s.SetRunOutcome(ctx, d1, OutcomeClean)
	s.SetRunOutcome(ctx, d2, OutcomeDrift)
	s.FinishRun(ctx, d2, StatusSucceeded, "")
	last, err := s.LastRun(ctx, pid, KindDrift)
	if err != nil || last.ID != d2 || last.Outcome != OutcomeDrift || last.CreatedBy.Valid {
		t.Errorf("%+v %v", last, err)
	}
	// A drift check doesn't retire the plan before it.
	if ok, _ := s.Applicable(ctx, plan); ok {
		t.Error("an unfinished plan is applicable")
	}
	s.FinishRun(ctx, plan, StatusSucceeded, "")
	if ok, _ := s.Applicable(ctx, plan); !ok {
		t.Error("a drift check retired the plan")
	}
	for status, want := range map[string]int64{OutcomeDrift: d2, OutcomeClean: d1} {
		if runs, _ := s.History(ctx, Filter{Status: status}, 10, 0); len(runs) != 1 || runs[0].ID != want {
			t.Errorf("%s: %+v", status, runs)
		}
	}
}

// TestMigrateKeepsProjects opens a database from before schedules and
// finds its projects with none.
func TestMigrateKeepsProjects(t *testing.T) {
	path := openAt(t, 4, "INSERT INTO projects (name, git_url, git_ref, path, conn3x_path, env, created_at, updated_at) VALUES ('old', 'u', 'main', '.', 'conn3x', '', 't', 't')")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ps, err := s.Projects(context.Background())
	if err != nil || len(ps) != 1 || ps[0].Name != "old" || ps[0].Schedule != "" || ps[0].WebhookURL != "" {
		t.Errorf("%+v %v", ps, err)
	}
}

// An event rule made before rules had a payload stays an Alertmanager rule.
func TestMigrateKeepsEventRulesAlertmanager(t *testing.T) {
	path := openAt(t, 19, `INSERT INTO projects (id, name, git_url, git_ref, path, conn3x_path, env, created_at, updated_at) VALUES (1, 'old', 'u', 'main', '.', 'conn3x', '', 't', 't');
	INSERT INTO event_rules (project_id, name, secret, alertname, labels, created_at) VALUES (1, 'disk', x'00', 'DiskFull', 'severity=critical', 't')`)
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rules, err := s.EventRules(context.Background(), 1)
	if err != nil || len(rules) != 1 || rules[0].Payload != PayloadAlertmanager || rules[0].Alertname != "DiskFull" {
		t.Errorf("%+v %v", rules, err)
	}
}

// openAt makes a database with only the first version migrations, runs
// query in it, and returns its path for Open to bring up to date.
func openAt(t *testing.T, version int, query string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ui.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, m := range migrations[:version] {
		if _, err := db.Exec(m); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(fmt.Sprintf("PRAGMA user_version = %d; %s", version, query)); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestUsers(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	id, err := s.CreateUser(ctx, "alice", "first-password")
	if err != nil {
		t.Fatal(err)
	}
	if u, err := s.User(ctx, id); err != nil || u.Name != "alice" || u.Admin || u.Disabled {
		t.Fatalf("new user %+v %v", u, err)
	}
	if err := s.SetUser(ctx, id, true, false); err != nil {
		t.Fatal(err)
	}
	if u, _ := s.UserNamed(ctx, "alice"); !u.Admin {
		t.Errorf("not made admin: %+v", u)
	}
	if _, err := s.UserNamed(ctx, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing user: %v", err)
	}

	// A new password works, the old one doesn't, and only the kept session
	// survives.
	keep, _, _ := s.Login(ctx, "alice", "first-password", time.Hour)
	other, _, _ := s.Login(ctx, "alice", "first-password", time.Hour)
	if _, err := s.SetPassword(ctx, id, "second-password", keep); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckPassword(ctx, id, "first-password"); !errors.Is(err, ErrNotFound) {
		t.Errorf("old password: %v", err)
	}
	if err := s.CheckPassword(ctx, id, "second-password"); err != nil {
		t.Errorf("new password: %v", err)
	}
	if _, _, err := s.Session(ctx, other); !errors.Is(err, ErrNotFound) {
		t.Error("another session outlived the password change")
	}
	if _, _, err := s.Session(ctx, keep); err != nil {
		t.Errorf("kept session: %v", err)
	}

	// Disabled, the user's sessions end and they can't sign in.
	if err := s.SetUser(ctx, id, false, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Session(ctx, keep); !errors.Is(err, ErrNotFound) {
		t.Error("session outlived disabling")
	}
	if _, _, err := s.Login(ctx, "alice", "second-password", time.Hour); !errors.Is(err, ErrNotFound) {
		t.Errorf("disabled user signed in: %v", err)
	}
	if err := s.SetUser(ctx, 999, false, false); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing user: %v", err)
	}
	if us, err := s.Users(ctx); err != nil || len(us) != 1 || !us[0].Disabled {
		t.Errorf("%+v %v", us, err)
	}
}

func TestRoles(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	web, _ := s.CreateProject(ctx, Project{Name: "web"})
	db, _ := s.CreateProject(ctx, Project{Name: "db"})
	alice, _ := s.CreateUser(ctx, "alice", "pw")
	bob, _ := s.CreateUser(ctx, "bob", "pw")
	if role, err := s.Role(ctx, web, alice); err != nil || role != "" {
		t.Errorf("no role: %q %v", role, err)
	}
	if err := s.SetRole(ctx, web, alice, RolePlanner); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRole(ctx, web, alice, RoleApprover); err != nil {
		t.Fatal(err)
	}
	s.SetRole(ctx, web, bob, RoleViewer)
	if err := s.SetRole(ctx, db, bob, "owner"); err == nil {
		t.Error("unknown role accepted")
	}
	if role, _ := s.Role(ctx, web, alice); role != RoleApprover {
		t.Errorf("role %q", role)
	}
	if ms, err := s.Members(ctx, web); err != nil || len(ms) != 2 || ms[0].Name != "alice" || ms[1].Role != RoleViewer {
		t.Errorf("%+v %v", ms, err)
	}
	if ps, err := s.MemberProjects(ctx, bob); err != nil || len(ps) != 1 || ps[0].ID != web {
		t.Errorf("%+v %v", ps, err)
	}

	// History keeps to the projects a user has a role on.
	r1, _ := s.CreateRun(ctx, web, KindPlan, alice)
	s.CreateRun(ctx, db, KindPlan, alice)
	if runs, _ := s.History(ctx, Filter{UserID: bob}, 10, 0); len(runs) != 1 || runs[0].ID != r1 {
		t.Errorf("bob's history %+v", runs)
	}
	s.SetRole(ctx, web, bob, "")
	if role, _ := s.Role(ctx, web, bob); role != "" {
		t.Errorf("role outlived its removal: %q", role)
	}

	for _, c := range []struct {
		have, want string
		ok         bool
	}{
		{RoleAdmin, RoleViewer, true}, {RoleApprover, RoleApprover, true}, {RolePlanner, RoleApprover, false},
		{RoleViewer, RolePlanner, false}, {"", RoleViewer, false}, {"owner", RoleViewer, false},
	} {
		if RoleAtLeast(c.have, c.want) != c.ok {
			t.Errorf("RoleAtLeast(%q, %q) = %v", c.have, c.want, !c.ok)
		}
	}
}

func TestAudit(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	alice, _ := s.CreateUser(ctx, "alice", "pw")
	web, _ := s.CreateProject(ctx, Project{Name: "web"})
	for _, e := range []Entry{
		{UserID: alice, UserName: "alice", Action: "sign-in"},
		{UserID: alice, UserName: "alice", ProjectID: web, ProjectName: "web", Action: "plan", Detail: "run 1"},
		{Action: "sign-in failed", Detail: "unknown name"},
	} {
		if err := s.Audit(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	got := func(f AuditFilter, limit, offset int) []string {
		es, err := s.AuditLog(ctx, f, limit, offset)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range es {
			out = append(out, e.Action)
		}
		return out
	}
	for _, c := range []struct {
		f             AuditFilter
		limit, offset int
		want          string
	}{
		{AuditFilter{}, 10, 0, "sign-in failed,plan,sign-in"},
		{AuditFilter{}, 1, 1, "plan"},
		{AuditFilter{UserID: alice}, 10, 0, "plan,sign-in"},
		{AuditFilter{ProjectID: web}, 10, 0, "plan"},
	} {
		if g := strings.Join(got(c.f, c.limit, c.offset), ","); g != c.want {
			t.Errorf("%+v: %s, want %s", c, g, c.want)
		}
	}

	// Deleting the project keeps its entries, and nothing edits or removes
	// one.
	s.DeleteProject(ctx, web)
	if es, _ := s.AuditLog(ctx, AuditFilter{ProjectID: web}, 10, 0); len(es) != 1 || es[0].ProjectName != "web" || es[0].UserName != "alice" || es[0].At == "" {
		t.Errorf("after delete %+v", es)
	}
	if _, err := s.db.Exec("UPDATE audit SET detail = 'x'"); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Errorf("update: %v", err)
	}
	if _, err := s.db.Exec("DELETE FROM audit"); err == nil {
		t.Error("delete allowed")
	}
}

// TestMigrateKeepsAdmin opens a database from before roles and finds its
// one user still an admin.
func TestMigrateKeepsAdmin(t *testing.T) {
	path := openAt(t, 5, "INSERT INTO users (name, password_hash, created_at) VALUES ('admin', 'x', 't')")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if u, err := s.UserNamed(context.Background(), "admin"); err != nil || !u.Admin || u.Disabled {
		t.Errorf("%+v %v", u, err)
	}
	id, _ := s.CreateUser(context.Background(), "new", "pw")
	if u, _ := s.User(context.Background(), id); u.Admin {
		t.Error("a new user is an admin")
	}
}

func TestCheckKey(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	if n, err := s.CheckKey(ctx); n != 0 || err != nil {
		t.Errorf("no key, nothing saved: %d %v", n, err)
	}
	key := make([]byte, 32)
	rand.Read(key)
	s.SetKey(key)
	pid, _ := s.CreateProject(ctx, Project{Name: "p"})
	s.SetCredential(ctx, pid, "TOKEN", CredEnv, []byte("tok-1"))
	if n, err := s.CheckKey(ctx); n != 1 || err != nil {
		t.Errorf("right key: %d %v", n, err)
	}
	s.aead = nil
	if n, err := s.CheckKey(ctx); n != 1 || err != nil {
		t.Errorf("no key says how many are saved: %d %v", n, err)
	}
	other := make([]byte, 32)
	rand.Read(other)
	s.SetKey(other)
	if _, err := s.CheckKey(ctx); err == nil || !strings.Contains(err.Error(), "rotate-key") || strings.Contains(err.Error(), "tok") {
		t.Errorf("wrong key: %v", err)
	}

	// An event rule's secret alone is enough to catch a wrong key.
	s.SetKey(key)
	s.DeleteCredential(ctx, pid, "TOKEN")
	if _, _, err := s.CreateEventRule(ctx, EventRule{ProjectID: pid, Name: "r", Mode: "report"}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.CheckKey(ctx); n != 0 || err != nil {
		t.Errorf("right key, a rule only: %d %v", n, err)
	}
	s.SetKey(other)
	if _, err := s.CheckKey(ctx); err == nil || !strings.Contains(err.Error(), "rotate-key") {
		t.Errorf("wrong key, a rule only: %v", err)
	}
}

func TestRotateKey(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	oldKey, newKey, wrong := make([]byte, 32), make([]byte, 32), make([]byte, 32)
	rand.Read(oldKey)
	rand.Read(newKey)
	rand.Read(wrong)
	if _, err := s.RotateKey(ctx, newKey); !errors.Is(err, ErrNoKey) {
		t.Errorf("rotate without a key: %v", err)
	}
	s.SetKey(oldKey)
	p, _ := s.CreateProject(ctx, Project{Name: "p"})
	q, _ := s.CreateProject(ctx, Project{Name: "q"})
	s.SetCredential(ctx, p, "ssh_key", CredFile, []byte("key one\n"))
	s.SetCredential(ctx, p, "TOKEN", CredEnv, []byte("tok-1"))
	s.SetCredential(ctx, q, "TOKEN", CredEnv, []byte("tok-2"))
	sealed := func() string {
		var b strings.Builder
		rows, _ := s.db.Query("SELECT value FROM credentials ORDER BY project_id, name")
		defer rows.Close()
		for rows.Next() {
			var v []byte
			rows.Scan(&v)
			b.Write(v)
		}
		return b.String()
	}

	// A wrong old key changes nothing, and logs nothing.
	before := sealed()
	s.SetKey(wrong)
	if _, err := s.RotateKey(ctx, newKey); err == nil || strings.Contains(err.Error(), "tok") {
		t.Errorf("wrong old key: %v", err)
	}
	if sealed() != before {
		t.Error("a failed rotation changed a value")
	}
	if log, _ := s.AuditLog(ctx, AuditFilter{}, 10, 0); len(log) != 0 {
		t.Errorf("a failed rotation was logged: %+v", log)
	}

	s.SetKey(oldKey)
	if n, err := s.RotateKey(ctx, newKey); n != 3 || err != nil {
		t.Fatalf("rotate: %d %v", n, err)
	}
	if sealed() == before {
		t.Error("values not re-sealed")
	}
	// The store moved to the new key; so does a fresh start with it, and
	// the values are what they were.
	for _, k := range [][]byte{nil, newKey} {
		if k != nil {
			s.SetKey(k)
		}
		ps, err := s.Secrets(ctx, p)
		qs, err2 := s.Secrets(ctx, q)
		if err != nil || err2 != nil || len(ps) != 2 || string(ps[0].Value) != "key one\n" || string(ps[1].Value) != "tok-1" || string(qs[0].Value) != "tok-2" {
			t.Errorf("after rotation: %+v %+v %v %v", ps, qs, err, err2)
		}
	}
	s.SetKey(oldKey)
	if _, err := s.CheckKey(ctx); err == nil {
		t.Error("the old key still opens the credentials")
	}

	log, _ := s.AuditLog(ctx, AuditFilter{}, 10, 0)
	if len(log) != 1 || log[0].Action != "credentials key rotated" || log[0].Detail != "3 credentials" {
		t.Errorf("audit: %+v", log)
	}
}

// A token made before tokens had a scope stays read-only, bound to no
// project.
func TestMigrateKeepsTokensRead(t *testing.T) {
	path := openAt(t, 18, "INSERT INTO users (name, password_hash, created_at) VALUES ('admin', 'x', 't');"+
		"INSERT INTO api_tokens (user_id, name, hash, created_at, expires_at) VALUES (1, 'old', '"+tokenHash(TokenPrefix+"old")+"', 't', '9999')")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	toks, err := s.APITokens(ctx, 1)
	if err != nil || len(toks) != 1 || toks[0].Scope != ScopeRead || toks[0].ProjectID != 0 {
		t.Fatalf("%+v %v", toks, err)
	}
	if _, tok, err := s.TokenUser(ctx, TokenPrefix+"old"); err != nil || tok.Scope != ScopeRead {
		t.Errorf("%+v %v", tok, err)
	}
	if _, err := s.db.Exec("UPDATE api_tokens SET scope='admin'"); err == nil {
		t.Error("a scope other than read or run was kept")
	}
}

// Every rule made before migration 23 stays on the conn3x-ui signature.
func TestMigrateKeepsEventRulesConn3xSigned(t *testing.T) {
	path := openAt(t, 22, `INSERT INTO projects (id, name, git_url, git_ref, path, conn3x_path, env, created_at, updated_at) VALUES (1, 'old', 'u', 'main', '.', 'conn3x', '', 't', 't');
	INSERT INTO event_rules (project_id, name, secret, payload, labels, created_at) VALUES (1, 'push', x'00', 'json', 'ref=refs/heads/main', 't')`)
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rules, err := s.EventRules(context.Background(), 1)
	if err != nil || len(rules) != 1 || rules[0].Signature != SignatureConn3x {
		t.Errorf("%+v %v", rules, err)
	}
	if _, err := s.db.Exec("UPDATE event_rules SET signature='none'"); err == nil {
		t.Error("an unknown signature scheme was stored")
	}
}

func TestMigrateAndKeepPlanLimit(t *testing.T) {
	path := openAt(t, 24, `INSERT INTO projects (id, name, git_url, git_ref, path, conn3x_path, env, created_at, updated_at) VALUES (1, 'web', 'u', 'main', '.', 'conn3x', '', 't', 't')`)
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	ctx := context.Background()
	id, err := s.CreatePlanRun(ctx, 1, 0, nil, "web*")
	if err != nil {
		t.Fatal(err)
	}
	rn, err := s.Run(ctx, id)
	if err != nil || rn.Limit != "web*" {
		t.Errorf("run %+v, %v", rn, err)
	}
	in, err := s.RunEventInput(ctx, id)
	if err != nil || in.Limit != "web*" {
		t.Errorf("run input %+v, %v", in, err)
	}

	if _, err := s.FinishRun(ctx, id, StatusSucceeded, ""); err != nil {
		t.Fatal(err)
	}
	applyID, err := s.CreateApply(ctx, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	apply, err := s.Run(ctx, applyID)
	if err != nil || apply.Limit != "web*" {
		t.Errorf("apply %+v, %v; want limit web*", apply, err)
	}
	applyIn, err := s.RunEventInput(ctx, applyID)
	if err != nil || applyIn.Limit != "web*" {
		t.Errorf("apply input %+v, %v; want limit web*", applyIn, err)
	}
	hist, err := s.History(ctx, Filter{ProjectID: 1}, 10, 0)
	if err != nil || len(hist) != 2 || hist[0].ID != applyID || hist[0].Limit != "web*" {
		t.Errorf("history %+v, %v", hist, err)
	}
}

// A conn3x-ui rule forgets delivery IDs after a day, since its timestamp
// window refuses anything older. A GitHub rule's request has no timestamp,
// so it keeps them as long as the rule lasts.
func TestSeeDeliveryKeepsGitHub(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	if err := s.SetKey(bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	pid, err := s.CreateProject(ctx, Project{Name: "p", GitURL: "u", GitRef: "main", Path: ".", Conn3xPath: "conn3x"})
	if err != nil {
		t.Fatal(err)
	}
	gh, _, err := s.CreateEventRule(ctx, EventRule{ProjectID: pid, Name: "gh", Payload: PayloadJSON, Signature: SignatureGitHub, Labels: "a=b", Mode: ModeReport, DebounceMinutes: 1})
	if err != nil {
		t.Fatal(err)
	}
	c3, _, err := s.CreateEventRule(ctx, EventRule{ProjectID: pid, Name: "c3", Payload: PayloadJSON, Labels: "a=b", Mode: ModeReport, DebounceMinutes: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{gh.ID, c3.ID} {
		if fresh, err := s.SeeDelivery(ctx, id, "old"); err != nil || !fresh {
			t.Fatal(fresh, err)
		}
	}
	if _, err := s.db.Exec("UPDATE event_deliveries SET received_at=?", time.Now().UTC().Add(-48*time.Hour).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SeeDelivery(ctx, c3.ID, "new"); err != nil {
		t.Fatal(err)
	}
	if fresh, _ := s.SeeDelivery(ctx, gh.ID, "old"); fresh {
		t.Error("a GitHub rule forgot a delivery ID after a day")
	}
	if fresh, _ := s.SeeDelivery(ctx, c3.ID, "old"); !fresh {
		t.Error("a conn3x-ui rule kept a delivery ID past a day")
	}
}

// A PostgreSQL store that won't open says so without the URL's password.
func TestOpenPostgresHidesPassword(t *testing.T) {
	for _, dsn := range []string{"postgres://ui:s3cret-pw@127.0.0.1:1/ui?connect_timeout=2", "postgres://ui:s3cret-pw@[bad/ui"} {
		if _, err := Open(dsn); err == nil || strings.Contains(err.Error(), "s3cret-pw") {
			t.Errorf("%v", err)
		}
	}
}

// An event body or audit detail that isn't valid UTF-8, or holds a NUL,
// which PostgreSQL refuses, is still written, so an event whose debounce
// was claimed still starts its run.
func TestBadText(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	if err := s.SetKey(make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	pid, _ := s.CreateProject(ctx, Project{Name: "p"})
	rule, _, err := s.CreateEventRule(ctx, EventRule{ProjectID: pid, Name: "r", Mode: ModeReport})
	if err != nil {
		t.Fatal(err)
	}
	bad := "a\x00b\xffc"
	id, err := s.CreateEventRun(ctx, rule, bad, EventInput{Limit: bad, Env: []string{"TF_VAR_x=" + bad}})
	if err != nil {
		t.Fatal(err)
	}
	if body, err := s.EventBody(ctx, id); err != nil || body != "ab\uFFFDc" {
		t.Errorf("%q %v", body, err)
	}
	if err := s.Audit(ctx, Entry{UserName: bad, ProjectName: bad, Action: bad, Detail: bad}); err != nil {
		t.Fatal(err)
	}
}

// Filters that take an ID, 0 for any, work with IDs past 32 bits, which
// PostgreSQL would read as int4 from the 0 alone.
func TestBigIDs(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	const big = 1 << 33
	if _, err := s.db.Exec("INSERT INTO users (id, name, password_hash, created_at) VALUES (?, 'u', '', '')", big); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("INSERT INTO projects (id, name, git_url, git_ref, path, conn3x_path, env, created_at, updated_at) VALUES (?, 'p', '', 'main', '.', 'conn3x', '', '', '')", big); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRole(ctx, big, big, RoleViewer); err != nil {
		t.Fatal(err)
	}
	if err := s.Audit(ctx, Entry{UserID: big, UserName: "u", ProjectID: big, ProjectName: "p", Action: "a"}); err != nil {
		t.Fatal(err)
	}
	if es, err := s.AuditLog(ctx, AuditFilter{UserID: big, ProjectID: big}, 10, 0); err != nil || len(es) != 1 {
		t.Errorf("audit log: %+v %v", es, err)
	}
	if err := s.AuditEach(ctx, AuditFilter{UserID: big}, 0, func(Entry) error { return nil }); err != nil {
		t.Errorf("audit each: %v", err)
	}
	if _, err := s.History(ctx, Filter{ProjectID: big, UserID: big}, 10, 0); err != nil {
		t.Errorf("history: %v", err)
	}
	if _, err := s.StepResults(ctx, big, ResultFilter{}, 10); err != nil {
		t.Errorf("step results: %v", err)
	}
	if _, err := s.HostSummaries(ctx, big); err != nil {
		t.Errorf("host summaries: %v", err)
	}
	if _, err := s.CreateAPIToken(ctx, big, "t", 1, ScopeRun, big); err != nil {
		t.Errorf("token: %v", err)
	}
}

// A PostgreSQL that doesn't answer fails Open within connectTimeout.
func TestOpenPostgresTimeout(t *testing.T) {
	defer func(d time.Duration) { connectTimeout = d }(connectTimeout)
	connectTimeout = 500 * time.Millisecond
	start := time.Now()
	// 192.0.2.0/24 is TEST-NET-1: nothing answers there.
	if _, err := Open("postgres://ui@192.0.2.1:5432/ui"); err == nil {
		t.Fatal("opened a database that isn't there")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
}

// On PostgreSQL the UI can run as a role with only DML grants, and none
// to change the audit log, once its owner has migrated the schema.
func TestPostgresRuntimeRole(t *testing.T) {
	dsn := os.Getenv("CONN3X_UI_TEST_POSTGRES")
	if dsn == "" {
		t.Skip("set CONN3X_UI_TEST_POSTGRES")
	}
	owner := pgSchema(t, dsn)
	s, err := Open(owner)
	if err != nil {
		t.Fatal(err)
	}
	schema := strings.TrimPrefix(regexp.MustCompile(`search_path=\w+`).FindString(owner), "search_path=")
	role, pw := "role_"+Token(6), Token(12)
	for _, q := range []string{
		"CREATE ROLE " + role + " LOGIN PASSWORD '" + pw + "'",
		"GRANT USAGE ON SCHEMA " + schema + " TO " + role,
		"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA " + schema + " TO " + role,
		"REVOKE UPDATE, DELETE ON audit FROM " + role,
	} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	t.Cleanup(func() {
		if admin, err := sql.Open("pgx", dsn); err == nil {
			admin.Exec("DROP OWNED BY " + role)
			admin.Exec("DROP ROLE " + role)
			admin.Close()
		}
	})
	u, _ := url.Parse(owner)
	u.User = url.UserPassword(role, pw)
	rt, err := Open(u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	ctx := context.Background()
	pid, err := rt.CreateProject(ctx, Project{Name: "p"})
	if err != nil {
		t.Fatal(err)
	}
	runID, err := rt.CreateRun(ctx, pid, KindPlan, 0)
	if err != nil {
		t.Fatal(err)
	}
	// What instances sharing the database need, as the runtime role.
	if ok, err := rt.Lease(ctx, "schedule", "a", time.Minute); !ok || err != nil {
		t.Fatalf("lease: %v %v", ok, err)
	}
	if err := rt.Release(ctx, "schedule", "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.RequestCancel(ctx, runID, true); err != nil {
		t.Fatal(err)
	}
	if err := rt.SaveRunFile(ctx, runID, "plan.bin", []byte("plan")); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.SharedKey(ctx, "sign-in"); err != nil {
		t.Fatal(err)
	}
	if err := rt.Audit(ctx, Entry{Action: "a"}); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.db.Exec("UPDATE audit SET detail = 'x'"); err == nil {
		t.Error("the runtime role changed the audit log")
	}
}
