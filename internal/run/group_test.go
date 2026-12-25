// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package run

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/conn3xorg/conn3x-ui/internal/store"
)

func change(host, circuit, step, item, action string) []byte {
	addr := fmt.Sprintf(`conn3x_command.%s__%s[\"%s\"]`, circuit, step, key(host, item))
	conn3x := fmt.Sprintf(`,"conn3x":{"circuit":%q,"step":%q,"host":%q,"item":%q}`, circuit, step, host, item)
	if host == "" {
		addr, conn3x = "digitalocean_droplet.web", ""
	}
	return []byte(fmt.Sprintf(`{"type":"planned_change","change":{"resource":{"addr":"%s","resource_type":"x","resource_name":"y"%s},"action":%q}}`, addr, conn3x, action))
}

func TestGroup(t *testing.T) {
	lines := [][]byte{
		[]byte(`{"type":"version","conn3x":"0.21.0"}`),
		[]byte(`{"type":"conn3x_ui","@message":"git clone"}`),
		change("web2", "box", "build", "", "create"),
		change("web1", "box", "build", "", "update"),
		change("web1", "box", "deploy", "a", "create"),
		change("web1", "box", "deploy", "b", "replace"),
		change("web1", "box", "noop", "", "noop"),
		change("", "", "", "", "create"),
		[]byte(`{"type":"resource_drift","change":{"resource":{"addr":"r","conn3x":{"circuit":"box","step":"motd","host":"web1"}},"action":"update"}}`),
		[]byte(`{"type":"diagnostic","diagnostic":{"severity":"warning","summary":"careful"}}`),
		[]byte(`not json at all`),
		[]byte(`{"type":"change_summary","changes":{"add":3,"change":1,"remove":0,"operation":"plan"}}`),
	}
	res := Group(lines)
	if len(res.Hosts) != 3 || res.Hosts[0].Name != "web1" || res.Hosts[1].Name != "web2" || res.Hosts[2].Name != "" {
		t.Fatalf("hosts %+v", res.Hosts)
	}
	w1 := res.Hosts[0]
	if len(w1.Steps) != 2 || w1.Steps[0].Name != "box.build" || w1.Steps[1].Name != "box.deploy" {
		t.Fatalf("web1 steps %+v", w1.Steps)
	}
	if a := w1.Steps[1].Actions; len(a) != 2 || a[0].Item != "a" || a[1].Action != "replace" {
		t.Fatalf("deploy actions %+v", a)
	}
	if o := res.Hosts[2]; len(o.Steps) != 1 || o.Steps[0].Name != "digitalocean_droplet.web" {
		t.Fatalf("other resources %+v", o.Steps)
	}
	if res.Summary == nil || res.Summary.Add != 3 || len(res.Diagnostics) != 1 || len(res.Drift) != 1 || len(res.Notes) != 1 {
		t.Fatalf("%+v", res)
	}
}

// key is the instance key: the host, and the item for a step with for_each.
func key(host, item string) string {
	if item != "" {
		return host + "/" + item
	}
	return host
}

func hook(typ, host, step, item, action string, elapsed float64) []byte {
	return []byte(fmt.Sprintf(`{"type":%q,"hook":{"resource":{"addr":"conn3x_command.box__%s[\"%s\"]","conn3x":{"circuit":"box","step":%q,"host":%q,"item":%q}},"action":%q,"elapsed_seconds":%g}}`, typ, step, key(host, item), step, host, item, action, elapsed))
}

// An apply streams each planned change, then its result: one row per
// step, the result's, and a planned change with no result stays, with no
// outcome, so the page can mark it not reached (conn3x-ui#113).
func TestGroupApplyPlannedThenResult(t *testing.T) {
	res := Group([][]byte{
		change("web1", "box", "build", "", "create"),
		change("web1", "box", "deploy", "a", "create"),
		change("web1", "box", "deploy", "b", "create"),
		change("web1", "box", "cleanup", "", "create"),
		hook("apply_start", "web1", "build", "", "create", 0),
		hook("apply_complete", "web1", "build", "", "create", 5),
		hook("apply_complete", "web1", "deploy", "b", "create", 1),
		hook("apply_errored", "web1", "deploy", "a", "create", 2),
	})
	if len(res.Hosts) != 1 || len(res.Hosts[0].Steps) != 3 {
		t.Fatalf("%+v", res.Hosts)
	}
	build, deploy, cleanup := res.Hosts[0].Steps[0].Actions, res.Hosts[0].Steps[1].Actions, res.Hosts[0].Steps[2].Actions
	if len(build) != 1 || build[0].Outcome != "ok" || build[0].Elapsed != 5 {
		t.Errorf("build %+v", build)
	}
	if len(deploy) != 2 || deploy[0].Item != "a" || deploy[0].Outcome != "failed" || deploy[1].Item != "b" || deploy[1].Outcome != "ok" {
		t.Errorf("deploy %+v", deploy)
	}
	if len(cleanup) != 1 || cleanup[0].Outcome != "" {
		t.Errorf("cleanup %+v", cleanup)
	}
	if got := res.StepResults(); len(got) != 3 {
		t.Errorf("step results %+v", got)
	}
}

// A replace starts and finishes twice on one address: the first result
// takes the planned row, the second gets its own.
func TestGroupApplyReplace(t *testing.T) {
	res := Group([][]byte{
		change("web1", "box", "build", "", "replace"),
		hook("apply_start", "web1", "build", "", "delete", 0),
		hook("apply_complete", "web1", "build", "", "delete", 1),
		hook("apply_start", "web1", "build", "", "create", 0),
		hook("apply_complete", "web1", "build", "", "create", 2),
	})
	a := res.Hosts[0].Steps[0].Actions
	if len(a) != 2 || a[0].Action != "delete" || a[0].Outcome != "ok" || a[1].Action != "create" || a[1].Outcome != "ok" || a[1].Elapsed != 2 {
		t.Errorf("%+v", a)
	}
}

// Two planned rows for one address: a result takes the first; the other
// keeps no outcome.
func TestGroupApplyTwoPlannedOneAddress(t *testing.T) {
	res := Group([][]byte{
		change("web1", "box", "build", "", "create"),
		change("web1", "box", "build", "", "update"),
		hook("apply_complete", "web1", "build", "", "create", 1),
	})
	a := res.Hosts[0].Steps[0].Actions
	if len(a) != 2 || a[0].Outcome != "ok" || a[1].Outcome != "" || a[1].Action != "update" || a[1].Started {
		t.Errorf("%+v", a)
	}
	// Started twice and killed: each start marks its own row.
	res = Group([][]byte{
		change("web1", "box", "build", "", "create"),
		change("web1", "box", "build", "", "update"),
		hook("apply_start", "web1", "build", "", "create", 0),
		hook("apply_start", "web1", "build", "", "update", 0),
	})
	if a := res.Hosts[0].Steps[0].Actions; len(a) != 2 || !a[0].Started || !a[1].Started {
		t.Errorf("started twice %+v", a)
	}
}

// A hard kill ends the stream after apply_start: that step is Started with
// no outcome, a step never started isn't, and a start with no planned
// change still gives a row.
func TestGroupApplyKilled(t *testing.T) {
	res := Group([][]byte{
		change("web1", "box", "build", "", "create"),
		change("web1", "box", "deploy", "", "create"),
		hook("apply_start", "web1", "build", "", "create", 0),
		hook("apply_start", "web2", "build", "", "create", 0),
	})
	if len(res.Hosts) != 2 {
		t.Fatalf("%+v", res.Hosts)
	}
	w1, w2 := res.Hosts[0].Steps, res.Hosts[1].Steps
	if len(w1) != 2 || len(w1[0].Actions) != 1 || !w1[0].Actions[0].Started || w1[0].Actions[0].Outcome != "" || w1[1].Actions[0].Started {
		t.Errorf("web1 %+v", w1)
	}
	if len(w2) != 1 || len(w2[0].Actions) != 1 || !w2[0].Actions[0].Started {
		t.Errorf("web2 %+v", w2)
	}
	if got := res.StepResults(); len(got) != 0 {
		t.Errorf("step results %+v", got)
	}
}

func TestGroupApply(t *testing.T) {
	lines := [][]byte{
		hook("apply_start", "web1", "build", "", "create", 0),
		hook("apply_progress", "web1", "build", "", "create", 10),
		hook("apply_complete", "web1", "build", "", "create", 12.5),
		hook("apply_complete", "web1", "deploy", "a", "create", 1),
		hook("apply_errored", "web1", "build", "x", "create", 3), // back to an earlier step
		[]byte(`{"type":"change_summary","changes":{"add":2,"change":0,"remove":0,"operation":"apply"}}`),
	}
	res := Group(lines)
	if len(res.Hosts) != 1 || len(res.Hosts[0].Steps) != 2 || !res.HasChanges() {
		t.Fatalf("%+v", res)
	}
	build, deploy := res.Hosts[0].Steps[0], res.Hosts[0].Steps[1]
	if len(build.Actions) != 2 || build.Actions[0].Outcome != "ok" || build.Actions[0].Elapsed != 12.5 || build.Actions[1].Outcome != "failed" || build.Actions[1].Item != "x" {
		t.Errorf("build %+v", build.Actions)
	}
	if len(deploy.Actions) != 1 || deploy.Actions[0].Item != "a" {
		t.Errorf("deploy %+v", deploy.Actions)
	}
	if (Result{}).HasChanges() || Group(nil).HasChanges() {
		t.Error("an empty result has changes")
	}
}

func TestValidateGitURL(t *testing.T) {
	ok := []string{"https://github.com/conn3xorg/conn3x.git", "ssh://git@github.com/x/y.git", "git@github.com:x/y.git", "github.com:x/y", "http://127.0.0.1:8080/x.git", "http://localhost/x.git"}
	bad := []string{"", "-oProxyCommand=evil", "file:///etc", "ext::sh -c evil", "/tmp/repo.git", "http://example.com/x.git", "https://", "git@host:ext::x", `C:\repo`, "host:: x"}
	for _, u := range ok {
		if err := ValidateGitURL(u); err != nil {
			t.Errorf("%q: %v", u, err)
		}
	}
	for _, u := range bad {
		if ValidateGitURL(u) == nil {
			t.Errorf("%q accepted", u)
		}
	}
}

// The table mirrors git check-ref-format --branch (git 2.55), with one
// deliberate difference: git reads a lone "@" as HEAD, which a clone
// can't take, so it's refused here.
func TestValidateGitRef(t *testing.T) {
	ok := []string{"main", "v1.2.3", "release/2026-12", "feature/a.b", "user@host", "a@b", "a{b}", "é-branch", "a-.b", "refs/heads/x", "x.lock.y", `"><script>`} // git takes the last; the page escapes it
	bad := []string{"", "@", "HEAD", "-main", "a b", "a..b", "a~1", "a^", "a:b", "a?", "a*", "a[b", `a\b`, "/a", "a/", "a//b", "a.",
		"a@{1}", "@{-1}", ".hidden", "a/.hidden", "a.lock", "a/b.lock/c", "a.lock/b", "a/./b", "a\tb", "a\nb", "a\x00b", "a\x7fb"}
	for _, r := range ok {
		if err := ValidateGitRef(r); err != nil {
			t.Errorf("%q: %v", r, err)
		}
	}
	for _, r := range bad {
		if ValidateGitRef(r) == nil {
			t.Errorf("%q accepted", r)
		}
	}
}

func TestValidateRepoPath(t *testing.T) {
	ok := []string{".", "circuits", "circuits/web", "a..b", "..hidden", "é", ".github", "a/.gitignore", "git", "a.git"}
	bad := []string{"", "/etc", "..", "../x", "a/../../x", "a/", "./a", "a//b", `a\b`, "a\tb", "a\x00b", "a\x7fb",
		".git", "a/.git", ".GIT/hooks", "a/.Git/b"}
	for _, p := range ok {
		if err := ValidateRepoPath(p); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
	for _, p := range bad {
		if ValidateRepoPath(p) == nil {
			t.Errorf("%q accepted", p)
		}
	}
}

// checkout re-checks a saved project's path before it runs git, since a
// project saved before the form checked it may leave the repository.
func TestCheckoutRefusesSavedPath(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "ui.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	// The git binary doesn't exist, so reaching the clone gives a git
	// clone error instead of the validator's.
	r := &Runner{Store: st, Log: log.New(io.Discard, "", 0), Git: filepath.Join(t.TempDir(), "git-must-not-run")}
	_, _, _, err = r.checkout(context.Background(), 1, store.Project{GitURL: "https://example.com/r.git", GitRef: "main", Path: "../x"}, "", nil)
	if want := ValidateRepoPath("../x"); err == nil || want == nil || err.Error() != want.Error() {
		t.Errorf("checkout: %v, want %v", err, want)
	}
}

// A symlink in the repository that resolves into .git is refused; one to
// an ordinary directory in the repository still works.
func TestWorkDirRefusesSymlinkIntoGit(t *testing.T) {
	repo := t.TempDir()
	for _, d := range []string{".git/hooks", "circuits/web"} {
		if err := os.MkdirAll(filepath.Join(repo, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	links := map[string]string{"viahooks": ".git/hooks", "viagit": ".git", "circuits/deep": "../.git/hooks", "web": "circuits/web"}
	for name, to := range links {
		if err := os.Symlink(to, filepath.Join(repo, name)); err != nil {
			t.Skipf("no symlinks here: %v", err)
		}
	}
	for _, p := range []string{"viahooks", "viagit", "circuits/deep"} {
		if _, err := workDir(repo, p); err == nil || !strings.Contains(err.Error(), ".git") {
			t.Errorf("workDir(%q): %v", p, err)
		}
	}
	if work, err := workDir(repo, "web"); err != nil || filepath.Base(work) != "web" {
		t.Errorf("workDir(web) = %q, %v", work, err)
	}
}

func TestHostOutcomes(t *testing.T) {
	hook := func(typ, host, step string) []byte {
		return []byte(fmt.Sprintf(`{"type":%q,"hook":{"resource":{"addr":"a.%s","conn3x":{"circuit":"box","step":%q,"host":%q}},"action":"create"}}`, typ, step, step, host))
	}
	plan := Group([][]byte{change("web1", "box", "build", "", "create"), change("", "", "", "", "create")}).HostOutcomes()
	if len(plan) != 1 || plan["web1"] != "changes" {
		t.Errorf("plan %v", plan)
	}
	apply := Group([][]byte{hook("apply_complete", "web1", "a"), hook("apply_errored", "web1", "b"), hook("apply_complete", "web2", "a")}).HostOutcomes()
	if len(apply) != 2 || apply["web1"] != "failed" || apply["web2"] != "ok" {
		t.Errorf("apply %v", apply)
	}
}

// A handler that ran in the last apply shows in a refresh-only plan's
// stream as drift (conn3x#1596). It has nothing on a host to drift, so the
// run page, the host's outcome and the fleet store leave it out. The
// lines are from conn3x v0.48.1.
func TestGroupSkipsHandlerDrift(t *testing.T) {
	b, err := os.ReadFile("testdata/drift-handler-and-file.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	res := Group(bytes.Split(bytes.TrimSpace(b), []byte("\n")))
	if len(res.Drift) != 1 || res.Drift[0].Addr != `conn3x_file.app__s2["box"]` {
		t.Fatalf("drift %+v", res.Drift)
	}
	res = Group(bytes.Split(bytes.TrimSpace(b), []byte("\n"))[1:])
	if len(res.Drift) != 0 || len(res.HostOutcomes()) != 0 || len(res.StepResults()) != 0 {
		t.Errorf("a handler alone drifted: %+v", res)
	}
}
