// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package run

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/conn3xorg/conn3x-ui/internal/store"
)

const testVersionLine = `{"@level":"info","@message":"Conn3x v0.21.0","conn3x":"0.21.0","tofu":"1.13.9","type":"version","ui":"1.2"}`

func waitForInterrupt(ch chan os.Signal, out io.Writer) {
	<-ch
	fmt.Fprintln(out, `{"@level":"error","@message":"Error: Interrupted","type":"diagnostic","diagnostic":{"severity":"error","summary":"Interrupted","detail":"the run was stopped"}}`)
	os.Exit(1)
}

// twoStep stands in for Conn3x v0.64.0's two interrupts. "plan_finishing"
// says so at the first and lets its running step finish, 32 s later,
// unless a second interrupt kills it first. "plan_deaf" ignores both.
func twoStep(mode string, ch chan os.Signal, out io.Writer) {
	if mode == "plan_deaf" {
		signal.Ignore(os.Interrupt)
		fmt.Fprintln(out, `{"type":"conn3x_fake","@message":"deaf"}`)
		time.Sleep(time.Hour)
	}
	<-ch
	fmt.Fprintln(out, `{"type":"conn3x_fake","@message":"first interrupt: running steps are finishing"}`)
	select {
	case <-ch:
		fmt.Fprintln(out, `{"type":"conn3x_fake","@message":"second interrupt: running steps killed, state saved"}`)
	case <-time.After(32 * time.Second):
		fmt.Fprintln(out, `{"type":"conn3x_fake","@message":"running steps finished, state saved"}`)
	}
	os.Exit(1)
}

func TestMain(m *testing.M) {
	mode := os.Getenv("CONN3X_FAKE")
	if mode == "" {
		os.Exit(m.Run())
	}
	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt)
	out := os.Stdout
	for _, a := range os.Args {
		if path, ok := strings.CutPrefix(a, "-json-into="); ok {
			f, err := os.Create(path)
			if err != nil {
				os.Exit(1)
			}
			out = f
		}
	}
	fmt.Fprintln(out, testVersionLine)
	if mode == "color" {
		// Coloured stderr unless -no-color, as conn3x writes it, then a
		// line with escapes -no-color can't stop, as a provider may write.
		if slices.Contains(os.Args, "-no-color") {
			fmt.Fprintf(os.Stderr, "%s plain\n", os.Args[1])
		} else {
			fmt.Fprintf(os.Stderr, "\x1b[31m%s coloured\x1b[0m\n", os.Args[1])
		}
		fmt.Fprint(os.Stderr, "\x1b[31m│\x1b[0m \x1b[0m\x1b[1m\x1b[31mError: x\n")
	}
	switch os.Args[1] {
	case "init":
		os.MkdirAll(".terraform", 0o755)
		os.WriteFile(".terraform/terraform.tfstate", []byte(`{"version":3,"backend":{"type":"http"}}`), 0o644)
	case "plan":
		if mode == "plan_hang" || mode == "drift_hang" {
			waitForInterrupt(interrupt, out)
		}
		if mode == "plan_finishing" || mode == "plan_deaf" {
			twoStep(mode, interrupt, out)
		}
		if mode == "plan_fail" {
			fmt.Fprintln(out, `{"@level":"error","@message":"Error: bad config","type":"diagnostic","diagnostic":{"severity":"error","summary":"bad config","detail":""}}`)
			os.Exit(1)
		}
		if mode == "plan_empty" {
			fmt.Fprintln(out, `{"type":"change_summary","@message":"No changes.","changes":{"add":0,"change":0,"remove":0,"operation":"plan"}}`)
		} else {
			fmt.Fprintln(out, `{"@level":"info","@message":"planned","type":"planned_change","change":{"resource":{"addr":"conn3x_command.box__build[\"web1\"]","resource_type":"conn3x_command","resource_name":"box__build","conn3x":{"circuit":"box","step":"build","host":"web1"}},"action":"create"}}`)
			fmt.Fprintln(out, `{"type":"change_summary","@message":"Plan: 1 to add, 0 to change, 0 to destroy.","changes":{"add":1,"change":0,"remove":0,"operation":"plan"}}`)
		}
		for _, a := range os.Args {
			if p, ok := strings.CutPrefix(a, "-out="); ok {
				os.WriteFile(p, []byte("plan"), 0o644)
			}
		}
	case "apply":
		if mode == "apply_hang" {
			waitForInterrupt(interrupt, out)
		}
		if mode == "apply_fail" {
			fmt.Fprintln(out, `{"@level":"info","@message":"web1 build","type":"apply_errored","hook":{"resource":{"addr":"conn3x_command.box__build[\"web1\"]","resource_type":"conn3x_command","resource_name":"box__build","conn3x":{"circuit":"box","step":"build","host":"web1"}},"action":"create","elapsed_seconds":0.2}}`)
			fmt.Fprintln(out, `{"@level":"error","@message":"Error: step failed","type":"diagnostic","diagnostic":{"severity":"error","summary":"step failed","detail":""}}`)
			os.Exit(1)
		}
		fmt.Fprintln(out, `{"@level":"info","@message":"web1 build","type":"apply_complete","hook":{"resource":{"addr":"conn3x_command.box__build[\"web1\"]","resource_type":"conn3x_command","resource_name":"box__build","conn3x":{"circuit":"box","step":"build","host":"web1"}},"action":"create","elapsed_seconds":0.2}}`)
		fmt.Fprintln(out, `{"type":"change_summary","@message":"Apply complete! Resources: 1 added, 0 changed, 0 destroyed.","changes":{"add":1,"change":0,"remove":0,"operation":"apply"}}`)
	}
}

type fakeMailer struct {
	mu   sync.Mutex
	sent []string
}

func (m *fakeMailer) Send(to []string, subject, body string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, strings.Join(to, ",")+"|"+subject+"|"+body)
	return nil
}

func (m *fakeMailer) take() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := slices.Clone(m.sent)
	m.sent = nil
	return out
}

func testGitRepo(t *testing.T) string {
	t.Helper()
	work := filepath.Join(t.TempDir(), "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "main.tf"), []byte("# circuits\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git(work, "init", "-q", "-b", "main")
	git(work, "add", ".")
	git(work, "commit", "-q", "-m", "init")
	root := t.TempDir()
	git(work, "clone", "-q", "--bare", work, filepath.Join(root, "repo.git"))
	execPath, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(&cgi.Handler{
		Path: filepath.Join(strings.TrimSpace(string(execPath)), "git-http-backend"),
		Env:  []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"},
	})
	t.Cleanup(srv.Close)
	return srv.URL + "/repo.git"
}

func TestNotifyPlanAndApply(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "ui.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ctx := context.Background()
	aliceID, err := st.CreateUser(ctx, "alice", "password123")
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var got []Notification
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var n Notification
		if err := json.NewDecoder(r.Body).Decode(&n); err != nil {
			t.Errorf("decode webhook: %v", err)
		}
		mu.Lock()
		got = append(got, n)
		mu.Unlock()
	}))
	defer hook.Close()

	takeWebhooks := func() []Notification {
		mu.Lock()
		defer mu.Unlock()
		out := slices.Clone(got)
		got = nil
		return out
	}

	mailer := &fakeMailer{}
	runner := mustNew(t, ctx, st, t.TempDir())
	runner.Log = log.New(io.Discard, "", 0)
	runner.Mailer = mailer
	t.Cleanup(runner.Wait)

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	repo := testGitRepo(t)

	newProject := func(name, fake, notifyEmail string) store.Project {
		t.Helper()
		id, err := st.CreateProject(ctx, store.Project{
			Name:        name,
			GitURL:      repo,
			GitRef:      "main",
			Path:        ".",
			Conn3xPath:  exe,
			Env:         "CONN3X_FAKE=" + fake,
			WebhookURL:  hook.URL,
			NotifyEmail: notifyEmail,
		})
		if err != nil {
			t.Fatal(err)
		}
		p, err := st.Project(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("plan with changes posts waiting and email", func(t *testing.T) {
		p := newProject("web", "plan_changes", "ops@example.com")
		planID, err := runner.StartPlan(ctx, p, aliceID, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		runner.Wait()

		ns := takeWebhooks()
		if len(ns) != 1 {
			t.Fatalf("got %d webhooks, want 1: %+v", len(ns), ns)
		}
		n := ns[0]
		wantText := fmt.Sprintf("Conn3x: web has a plan by alice waiting for approval (run %d)", planID)
		if n.Project != "web" || n.RunID != planID || n.Status != store.StatusSucceeded || n.Outcome != "waiting" ||
			n.Link != fmt.Sprintf("/runs/%d", planID) || !slices.Equal(n.Hosts, []string{"web1"}) || n.Limit != "" || n.Text != wantText {
			t.Errorf("unexpected notification: %+v", n)
		}
		emails := mailer.take()
		wantEmail := fmt.Sprintf("ops@example.com|%s|%s\n\nHosts: web1\n\nRun %d: /runs/%d\n", wantText, wantText, planID, planID)
		if len(emails) != 1 || emails[0] != wantEmail {
			t.Errorf("unexpected emails: %q, want %q", emails, wantEmail)
		}
	})

	t.Run("limited plan with changes includes limit in webhook and email", func(t *testing.T) {
		p := newProject("web-lim", "plan_changes", "ops@example.com")
		planID, err := runner.StartPlan(ctx, p, aliceID, nil, "web1")
		if err != nil {
			t.Fatal(err)
		}
		runner.Wait()

		ns := takeWebhooks()
		if len(ns) != 1 {
			t.Fatalf("got %d webhooks, want 1: %+v", len(ns), ns)
		}
		n := ns[0]
		wantText := fmt.Sprintf("Conn3x: web-lim has a plan by alice waiting for approval (run %d)", planID)
		if n.Limit != "web1" || n.Text != wantText || !slices.Equal(n.Hosts, []string{"web1"}) {
			t.Errorf("unexpected notification: %+v", n)
		}
		emails := mailer.take()
		wantEmail := fmt.Sprintf("ops@example.com|%s|%s\n\nLimit: web1\n\nHosts: web1\n\nRun %d: /runs/%d\n", wantText, wantText, planID, planID)
		if len(emails) != 1 || emails[0] != wantEmail {
			t.Errorf("unexpected emails: %q, want %q", emails, wantEmail)
		}
	})

	t.Run("plan with no changes posts nothing", func(t *testing.T) {
		p := newProject("empty", "plan_empty", "ops@example.com")
		if _, err := runner.StartPlan(ctx, p, aliceID, nil, ""); err != nil {
			t.Fatal(err)
		}
		runner.Wait()

		if ns := takeWebhooks(); len(ns) != 0 {
			t.Errorf("got webhooks %+v, want none", ns)
		}
		if emails := mailer.take(); len(emails) != 0 {
			t.Errorf("got emails %q, want none", emails)
		}
	})

	t.Run("failed plan posts failed", func(t *testing.T) {
		p := newProject("broken", "plan_fail", "")
		planID, err := runner.StartPlan(ctx, p, aliceID, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		runner.Wait()

		ns := takeWebhooks()
		if len(ns) != 1 {
			t.Fatalf("got %d webhooks, want 1: %+v", len(ns), ns)
		}
		n := ns[0]
		wantText := fmt.Sprintf("Conn3x: alice's plan of broken failed (run %d)", planID)
		if n.RunID != planID || n.Status != store.StatusFailed || n.Outcome != "" || n.Text != wantText || len(n.Hosts) != 0 {
			t.Errorf("unexpected notification: %+v", n)
		}
	})

	t.Run("failed apply posts failed", func(t *testing.T) {
		p := newProject("web-fail", "apply_fail", "")
		planID, err := runner.StartPlan(ctx, p, aliceID, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		runner.Wait()
		takeWebhooks() // discard the plan waiting notification

		plan, err := st.Run(ctx, planID)
		if err != nil {
			t.Fatal(err)
		}
		applyID, err := runner.StartApply(ctx, plan, p, aliceID)
		if err != nil {
			t.Fatal(err)
		}
		runner.Wait()

		ns := takeWebhooks()
		if len(ns) != 1 {
			t.Fatalf("got %d webhooks, want 1: %+v", len(ns), ns)
		}
		n := ns[0]
		wantText := fmt.Sprintf("Conn3x: alice's apply to web-fail failed (run %d)", applyID)
		if n.RunID != applyID || n.Status != store.StatusFailed || n.Outcome != "" ||
			n.Link != fmt.Sprintf("/runs/%d", applyID) || !slices.Equal(n.Hosts, []string{"web1"}) || n.Text != wantText {
			t.Errorf("unexpected notification: %+v", n)
		}
	})

	t.Run("limited failed plan and apply carry limit", func(t *testing.T) {
		pFail := newProject("broken-lim", "plan_fail", "ops@example.com")
		_, err := runner.StartPlan(ctx, pFail, aliceID, nil, "web*")
		if err != nil {
			t.Fatal(err)
		}
		runner.Wait()

		ns := takeWebhooks()
		if len(ns) != 1 || ns[0].Limit != "web*" {
			t.Fatalf("failed plan webhook = %+v, want Limit=web*", ns)
		}
		emails := mailer.take()
		if len(emails) != 1 || !strings.Contains(emails[0], "\nLimit: web*\n") {
			t.Errorf("failed plan email = %q, want Limit: web*", emails)
		}

		pApply := newProject("apply-lim", "apply_fail", "ops@example.com")
		planID, err := runner.StartPlan(ctx, pApply, aliceID, nil, "web1")
		if err != nil {
			t.Fatal(err)
		}
		runner.Wait()
		takeWebhooks()
		mailer.take()

		plan, err := st.Run(ctx, planID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.StartApply(ctx, plan, pApply, aliceID); err != nil {
			t.Fatal(err)
		}
		runner.Wait()

		ns = takeWebhooks()
		if len(ns) != 1 || ns[0].Limit != "web1" {
			t.Fatalf("failed apply webhook = %+v, want Limit=web1", ns)
		}
		emails = mailer.take()
		if len(emails) != 1 || !strings.Contains(emails[0], "\nLimit: web1\n") {
			t.Errorf("failed apply email = %q, want Limit: web1", emails)
		}

		// Scheduled notifications also include the stored run limit when present.
		runner.notifyScheduled(pApply, planID, store.StatusSucceeded, "waiting", "scheduled summary")
		ns = takeWebhooks()
		if len(ns) != 1 || ns[0].Limit != "web1" {
			t.Fatalf("scheduled webhook = %+v, want Limit=web1", ns)
		}
		emails = mailer.take()
		if len(emails) != 1 || !strings.Contains(emails[0], "\nLimit: web1\n") {
			t.Errorf("scheduled email = %q, want Limit: web1", emails)
		}
	})

	t.Run("successful apply posts nothing", func(t *testing.T) {
		p := newProject("web-ok", "apply_ok", "ops@example.com")
		planID, err := runner.StartPlan(ctx, p, aliceID, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		runner.Wait()
		takeWebhooks() // discard the plan waiting notification
		mailer.take()

		plan, err := st.Run(ctx, planID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.StartApply(ctx, plan, p, aliceID); err != nil {
			t.Fatal(err)
		}
		runner.Wait()

		if ns := takeWebhooks(); len(ns) != 0 {
			t.Errorf("got webhooks %+v, want none", ns)
		}
		if emails := mailer.take(); len(emails) != 0 {
			t.Errorf("got emails %q, want none", emails)
		}
	})
}

// waitForSecondVersion blocks until runID has started its plan, apply, or
// drift step (the first version event comes from init, the second from the
// step itself).
func waitForSecondVersion(t *testing.T, st *store.Store, r *Runner, runID int64) {
	t.Helper()
	lines, stop := r.Subscribe(runID)
	defer stop()
	stored, lastSeq, err := st.Events(context.Background(), runID)
	if err != nil {
		t.Fatal(err)
	}
	versions := 0
	for _, b := range stored {
		if strings.Contains(string(b), `"type":"version"`) {
			versions++
		}
	}
	if versions >= 2 {
		return
	}
	for l := range lines {
		if l.Done {
			t.Fatalf("run %d finished before reaching 2nd version", runID)
		}
		if l.Seq <= lastSeq {
			continue
		}
		if strings.Contains(string(l.Data), `"type":"version"`) {
			versions++
			if versions >= 2 {
				return
			}
		}
	}
	t.Fatalf("run %d subscription closed before reaching 2nd version", runID)
}

func TestNotifyQuiet(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "ui.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ctx := context.Background()
	aliceID, err := st.CreateUser(ctx, "alice", "password123")
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var got []Notification
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var n Notification
		if err := json.NewDecoder(r.Body).Decode(&n); err != nil {
			t.Errorf("decode webhook: %v", err)
		}
		mu.Lock()
		got = append(got, n)
		mu.Unlock()
	}))
	defer hook.Close()

	takeWebhooks := func() []Notification {
		mu.Lock()
		defer mu.Unlock()
		out := slices.Clone(got)
		got = nil
		return out
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	repo := testGitRepo(t)
	dataDir := t.TempDir()

	newProject := func(name, fake string) store.Project {
		t.Helper()
		id, err := st.CreateProject(ctx, store.Project{
			Name:        name,
			GitURL:      repo,
			GitRef:      "main",
			Path:        ".",
			Conn3xPath:  exe,
			Env:         "CONN3X_FAKE=" + fake,
			WebhookURL:  hook.URL,
			NotifyEmail: "ops@example.com",
		})
		if err != nil {
			t.Fatal(err)
		}
		p, err := st.Project(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("cancelled plan posts nothing", func(t *testing.T) {
		mailer := &fakeMailer{}
		runner := mustNew(t, ctx, st, dataDir)
		runner.Log = log.New(io.Discard, "", 0)
		runner.Mailer = mailer
		t.Cleanup(runner.Wait)

		p := newProject("cancel-plan", "plan_hang")
		planID, err := runner.StartPlan(ctx, p, aliceID, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		waitForSecondVersion(t, st, runner, planID)
		if err := runner.Cancel(planID, false); err != nil {
			t.Fatal(err)
		}
		runner.Wait()

		rn, err := st.Run(ctx, planID)
		if err != nil || rn.Status != store.StatusCancelled {
			t.Fatalf("run status %q, err %v, want %q", rn.Status, err, store.StatusCancelled)
		}
		if ns := takeWebhooks(); len(ns) != 0 {
			t.Errorf("got webhooks %+v, want none", ns)
		}
		if emails := mailer.take(); len(emails) != 0 {
			t.Errorf("got emails %q, want none", emails)
		}
	})

	t.Run("cancelled apply posts nothing", func(t *testing.T) {
		mailer := &fakeMailer{}
		runner := mustNew(t, ctx, st, dataDir)
		runner.Log = log.New(io.Discard, "", 0)
		runner.Mailer = mailer
		t.Cleanup(runner.Wait)

		p := newProject("cancel-apply", "apply_hang")
		planID, err := runner.StartPlan(ctx, p, aliceID, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		runner.Wait()
		takeWebhooks() // discard the plan waiting notification
		mailer.take()

		plan, err := st.Run(ctx, planID)
		if err != nil {
			t.Fatal(err)
		}
		applyID, err := runner.StartApply(ctx, plan, p, aliceID)
		if err != nil {
			t.Fatal(err)
		}
		waitForSecondVersion(t, st, runner, applyID)
		if err := runner.Cancel(applyID, false); err != nil {
			t.Fatal(err)
		}
		runner.Wait()

		rn, err := st.Run(ctx, applyID)
		if err != nil || rn.Status != store.StatusCancelled {
			t.Fatalf("run status %q, err %v, want %q", rn.Status, err, store.StatusCancelled)
		}
		if ns := takeWebhooks(); len(ns) != 0 {
			t.Errorf("got webhooks %+v, want none", ns)
		}
		if emails := mailer.take(); len(emails) != 0 {
			t.Errorf("got emails %q, want none", emails)
		}
	})

	t.Run("shutdown mid-run posts nothing", func(t *testing.T) {
		for _, kind := range []string{store.KindPlan, store.KindApply, store.KindDrift} {
			t.Run(kind, func(t *testing.T) {
				mailer := &fakeMailer{}
				runCtx, cancelRunner := context.WithCancel(ctx)
				runner := mustNew(t, runCtx, st, dataDir)
				runner.Log = log.New(io.Discard, "", 0)
				runner.Mailer = mailer
				t.Cleanup(func() {
					cancelRunner()
					runner.Wait()
				})

				var p store.Project
				var runID int64
				var err error
				switch kind {
				case store.KindPlan:
					p = newProject("shutdown-plan", "plan_hang")
					runID, err = runner.StartPlan(ctx, p, aliceID, nil, "")
				case store.KindDrift:
					p = newProject("shutdown-drift", "drift_hang")
					runID, err = runner.StartDrift(ctx, p, aliceID)
				case store.KindApply:
					p = newProject("shutdown-apply", "apply_hang")
					planID, perr := runner.StartPlan(ctx, p, aliceID, nil, "")
					if perr != nil {
						t.Fatal(perr)
					}
					runner.Wait()
					takeWebhooks() // discard the plan waiting notification
					mailer.take()
					plan, perr := st.Run(ctx, planID)
					if perr != nil {
						t.Fatal(perr)
					}
					runID, err = runner.StartApply(ctx, plan, p, aliceID)
				}
				if err != nil {
					t.Fatal(err)
				}
				waitForSecondVersion(t, st, runner, runID)
				cancelRunner()
				runner.Wait()

				rn, err := st.Run(ctx, runID)
				if err != nil || rn.Status != store.StatusFailed {
					t.Fatalf("run status %q, err %v, want %q", rn.Status, err, store.StatusFailed)
				}
				if ns := takeWebhooks(); len(ns) != 0 {
					t.Errorf("got webhooks %+v, want none", ns)
				}
				if emails := mailer.take(); len(emails) != 0 {
					t.Errorf("got emails %q, want none", emails)
				}
			})
		}
	})
}
