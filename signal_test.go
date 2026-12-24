// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/conn3xorg/conn3x-ui/internal/store"
)

// TestMain makes the test binary stand in for conn3x, with CONN3X_FAKE
// set, or for the UI, with CONN3X_UI_SERVE set.
func TestMain(m *testing.M) {
	if os.Getenv("CONN3X_FAKE") != "" { // first: the fake inherits the UI's environment
		fakeConn3x()
	}
	if os.Getenv("CONN3X_UI_SERVE") != "" {
		// The test holds stdin open; EOF means it died, so shut down as on
		// Ctrl-C, which stops the fake conn3x too, and don't outlive it.
		go func() {
			io.Copy(io.Discard, os.Stdin)
			if p, err := os.FindProcess(os.Getpid()); err == nil {
				p.Signal(os.Interrupt)
			}
			time.Sleep(45 * time.Second)
			os.Exit(3)
		}()
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// fakeConn3x stands in for Conn3x v0.64.0's two interrupts: its plan says
// it's ready, then logs each interrupt it gets and exits at the second.
func fakeConn3x() {
	interrupt := make(chan os.Signal, 2)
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
	fmt.Fprintln(out, `{"@level":"info","@message":"Conn3x v0.64.0","conn3x":"0.64.0","tofu":"1.13.9","type":"version","ui":"1.2"}`)
	switch os.Args[1] {
	case "init":
		os.MkdirAll(".terraform", 0o755)
		os.WriteFile(".terraform/terraform.tfstate", []byte(`{"version":3,"backend":{"type":"http"}}`), 0o644)
		os.Exit(0)
	case "plan":
		os.WriteFile(filepath.Join(os.Getenv("CONN3X_FAKE_DIR"), "ready"), nil, 0o644)
		for _, msg := range []string{"first interrupt: running steps are finishing", "second interrupt: running steps killed, state saved"} {
			select {
			case <-interrupt:
				fmt.Fprintf(out, "{\"type\":\"conn3x_fake\",\"@message\":%q}\n", msg)
			case <-time.After(time.Minute): // a UI that died without interrupting doesn't leave this behind
				os.Exit(2)
			}
		}
	}
	os.Exit(1)
}

// SIGTERM, from docker stop, Kubernetes or systemd, shuts the UI down as
// SIGINT does: conn3x gets both interrupts, the run is saved as failed
// and the UI exits.
func TestServeStopsRunsOnSignal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no signals to send on Windows")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	gitURL := testGitRepo(t)
	// The child must not see this: it would migrate and lease that database.
	t.Setenv(databaseEnv, "postgres://conn3x@db.invalid/nope")
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			data, fakeDir := t.TempDir(), t.TempDir()
			dbPath := filepath.Join(data, "conn3x-ui.db")
			ctx := context.Background()
			st, err := store.Open(dbPath)
			if err != nil {
				t.Fatal(err)
			}
			uid, err := st.CreateUser(ctx, "admin", "password123")
			if err == nil {
				err = st.SetUser(ctx, uid, true, false)
			}
			if err != nil {
				t.Fatal(err)
			}
			pid, err := st.CreateProject(ctx, store.Project{Name: "web", GitURL: gitURL, GitRef: "main", Path: ".", Conn3xPath: exe, Env: "CONN3X_FAKE=plan\nCONN3X_FAKE_DIR=" + fakeDir})
			if err != nil {
				t.Fatal(err)
			}
			token, err := st.CreateAPIToken(ctx, uid, "test", 1, store.ScopeRun, 0)
			if err != nil {
				t.Fatal(err)
			}
			st.Close()

			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := l.Addr().String()
			l.Close()
			ui := exec.CommandContext(t.Context(), exe, "serve", "-listen", addr, "-data", data, "-sandbox", "off")
			home := t.TempDir()
			// Nothing from the developer's environment: no CONN3X_UI_DATABASE, key or PG* settings.
			ui.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "TMPDIR=" + home, "CONN3X_UI_SERVE=1"}
			if _, err := ui.StdinPipe(); err != nil { // closed by Wait, or by the OS if this test dies
				t.Fatal(err)
			}
			logFile, err := os.Create(filepath.Join(t.TempDir(), "ui.log"))
			if err != nil {
				t.Fatal(err)
			}
			defer logFile.Close()
			ui.Stdout, ui.Stderr = logFile, logFile
			uiLog := func() string { b, _ := os.ReadFile(logFile.Name()); return string(b) }
			if err := ui.Start(); err != nil {
				t.Fatal(err)
			}
			exited := make(chan error, 1)
			go func() { exited <- ui.Wait() }()
			t.Cleanup(func() {
				ui.Process.Kill()
				<-exited
			})

			var resp *http.Response
			for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
				req, _ := http.NewRequest("POST", fmt.Sprintf("http://%s/api/v1/projects/%d/plan", addr, pid), nil)
				req.Header.Set("Authorization", "Bearer "+token)
				if resp, err = http.DefaultClient.Do(req); err == nil || time.Now().After(deadline) {
					break
				}
			}
			if err != nil {
				t.Fatalf("start a plan: %v\n%s", err, uiLog())
			}
			var started struct {
				RunID int64 `json:"run_id"`
			}
			json.NewDecoder(resp.Body).Decode(&started)
			resp.Body.Close()
			if resp.StatusCode != http.StatusCreated || started.RunID == 0 {
				t.Fatalf("start a plan: %d\n%s", resp.StatusCode, uiLog())
			}
			for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
				if _, err := os.Stat(filepath.Join(fakeDir, "ready")); err == nil {
					break
				} else if time.Now().After(deadline) {
					t.Fatalf("the plan never started\n%s", uiLog())
				}
			}

			if err := ui.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-exited:
				exited <- err // for the cleanup
				if err != nil {
					t.Fatalf("UI exited with %v\n%s", err, uiLog())
				}
			case <-time.After(45 * time.Second):
				t.Fatalf("UI didn't exit after %v\n%s", sig, uiLog())
			}

			st, err = store.Open(dbPath)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			rn, err := st.Run(ctx, started.RunID)
			if err != nil {
				t.Fatal(err)
			}
			lines, _, err := st.Events(ctx, started.RunID)
			if err != nil {
				t.Fatal(err)
			}
			var log strings.Builder
			for _, l := range lines {
				log.Write(l)
				log.WriteByte('\n')
			}
			if rn.Status != store.StatusFailed || !strings.Contains(log.String(), "first interrupt") || !strings.Contains(log.String(), "second interrupt") {
				t.Errorf("after %v: run %s, want failed with both interrupts:\n%s", sig, rn.Status, log.String())
			}
		})
	}
}

// testGitRepo serves a one-commit repository over http, as the run tests do.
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
