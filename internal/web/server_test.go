// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package web

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cgi"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/conn3xorg/conn3x-ui/internal/run"
	"github.com/conn3xorg/conn3x-ui/internal/store"
)

const versionLine = `{"@level":"info","@message":"Conn3x v0.21.0","conn3x":"0.21.0","tofu":"1.13.9","type":"version","ui":"1.2"}`

func changeLine(host, step, action string) string {
	return fmt.Sprintf(`{"@level":"info","@message":"planned","type":"planned_change","change":{"resource":{"addr":"conn3x_command.box__%s[\"%s\"]","resource_type":"conn3x_command","resource_name":"box__%s","conn3x":{"circuit":"box","step":"%s","host":"%s"}},"action":"%s"}}`, step, host, step, step, host, action)
}

func hookLine(typ, host, step, action string, elapsed float64) string {
	return fmt.Sprintf(`{"@level":"info","@message":"%s %s","type":"%s","hook":{"resource":{"addr":"conn3x_command.box__%s[\"%s\"]","resource_type":"conn3x_command","resource_name":"box__%s","conn3x":{"circuit":"box","step":"%s","host":"%s"}},"action":"%s","elapsed_seconds":%g}}`, host, step, typ, step, host, step, step, host, action, elapsed)
}

// waitForInterrupt blocks until SIGINT, as conn3x does mid-step, then
// exits 1 the way an interrupted conn3x does.
func waitForInterrupt(ch chan os.Signal) {
	<-ch
	fmt.Println(`{"@level":"error","@message":"Error: Interrupted","type":"diagnostic","diagnostic":{"severity":"error","summary":"Interrupted","detail":"the run was stopped"}}`)
	os.Exit(1)
}

// TestMain lets the test binary stand in for conn3x. CONN3X_FAKE, which
// reaches it through the project's environment, picks what it does:
// "plan" configures an http backend and plans and applies, "local" leaves
// state local, "stale" refuses the apply the way a stale plan is refused,
// "hang" makes the plan wait for an interrupt, "finishing" for two, "killed"
// stops the apply mid-step the way a hard kill does, "creds" prints the
// credentials it was given and fails with one in its error. An apply writes its stream
// to -json-into and a report to -report, as a real one does. A plan
// -refresh-only finds nothing, except in "drift", where web1 drifted and,
// with -detailed-exitcode, it exits 2. A plan prints TF_VAR_app_version
// when it has one.
func TestMain(m *testing.M) {
	mode := os.Getenv("CONN3X_FAKE")
	if mode == "" {
		if os.Getenv("CONN3X_UI_TEST_POSTGRES") != "" {
			eventPoll = 20 * time.Millisecond // streams read from the database
		}
		os.Exit(m.Run())
	}
	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt) // before the version line, so a test that sees it can cancel
	out, report := os.Stdout, ""
	for _, a := range os.Args {
		if path, ok := strings.CutPrefix(a, "-json-into="); ok {
			out, _ = os.Create(path)
		}
		if path, ok := strings.CutPrefix(a, "-report="); ok {
			report = path
		}
		if a == "-json" && report != "" {
			fmt.Fprintln(os.Stderr, "Error: -report doesn't go with -json")
			os.Exit(1)
		}
	}
	if os.Args[1] != "show" { // show -json prints the plan alone
		fmt.Fprintln(out, versionLine)
	}
	switch os.Args[1] {
	case "init":
		if mode != "local" {
			os.MkdirAll(".terraform", 0o755)
			os.WriteFile(".terraform/terraform.tfstate", []byte(`{"version":3,"backend":{"type":"http"}}`), 0o644)
		}
	case "plan":
		args, _ := json.Marshal(os.Args[2:])
		fmt.Fprintf(out, "{\"type\":\"conn3x_fake\",\"@message\":%q}\n", "arguments "+string(args))
		// A -limit naming a host it doesn't have matches nothing, as conn3x
		// warns, and a plan finds no changes.
		// A -limit with a host it has and one it hasn't plans the first, and
		// names the other, as Conn3x v0.26.0 does.
		if slices.ContainsFunc(os.Args, func(a string) bool { return strings.Contains(a, "=phantom") }) {
			fmt.Println(`{"@level":"warn","@message":"Warning: -limit term =phantom matched no host","type":"diagnostic","diagnostic":{"severity":"warning","summary":"-limit term =phantom matched no host","detail":""}}`)
			// "phantomclean" is a project whose known host hasn't drifted.
			if os.Getenv("CONN3X_FAKE_WEB1") == "clean" && slices.Contains(os.Args, "-refresh-only") {
				return
			}
		}
		if slices.ContainsFunc(os.Args, func(a string) bool { return strings.Contains(a, "ghost") }) {
			fmt.Println(`{"@level":"warn","@message":"Warning: -limit matched no host","type":"diagnostic","diagnostic":{"severity":"warning","summary":"-limit matched no host","detail":""}}`)
			return
		}
		if slices.Contains(os.Args, "-refresh-only") {
			if strings.HasPrefix(mode, "drift") {
				fmt.Println(strings.Replace(changeLine("web1", "build", "update"), "planned_change", "resource_drift", 1))
				if slices.Contains(os.Args, "-detailed-exitcode") {
					os.Exit(2)
				}
			}
			return
		}
		if mode == "hang" {
			waitForInterrupt(interrupt)
		}
		if mode == "finishing" { // Conn3x v0.64.0: the first interrupt lets the running steps finish
			<-interrupt
			fmt.Println(`{"type":"conn3x_fake","@message":"first interrupt: running steps are finishing"}`)
			waitForInterrupt(interrupt)
		}
		if mode == "creds" {
			path := os.Getenv("CONN3X_CRED_SSH_KEY")
			key, _ := os.ReadFile(path)
			fileMode, dirMode := "missing", "missing"
			if st, err := os.Stat(path); err == nil {
				fileMode = st.Mode().Perm().String()
			}
			if st, err := os.Stat(filepath.Dir(path)); err == nil {
				dirMode = st.Mode().Perm().String()
			}
			line, _ := json.Marshal(map[string]string{"type": "conn3x_fake", "@message": fmt.Sprintf("file %s %s %s %s", path, fileMode, dirMode, key)})
			fmt.Println(string(line))
			fmt.Fprintln(os.Stderr, "token "+os.Getenv("API_TOKEN"))
			// The token split by a colour code, which a mask must still find.
			tok := os.Getenv("API_TOKEN")
			split := tok[:4] + "\x1b[1m" + tok[4:]
			fmt.Fprintln(os.Stderr, "split "+split)
			line, _ = json.Marshal(map[string]string{"type": "conn3x_fake", "@message": "split " + split})
			fmt.Println(string(line))
			line, _ = json.Marshal(map[string]any{"@level": "error", "@message": "Error: bad token", "type": "diagnostic", "diagnostic": map[string]string{"severity": "error", "summary": "bad token " + split, "detail": ""}})
			fmt.Println(string(line))
			os.Exit(1)
		}
		if v, ok := os.LookupEnv("TF_VAR_app_version"); ok {
			line, _ := json.Marshal(map[string]string{"type": "conn3x_fake", "@message": "var app_version=" + v})
			fmt.Println(string(line))
		}
		fmt.Println(changeLine("web2", "build", "create"))
		fmt.Println(changeLine("web1", "build", "update"))
		fmt.Println(changeLine("web1", "deploy", "create"))
		fmt.Println(`{"type":"change_summary","@message":"Plan: 2 to add, 1 to change, 0 to destroy.","changes":{"add":2,"change":1,"remove":0,"operation":"plan"}}`)
		for _, a := range os.Args {
			if out, ok := strings.CutPrefix(a, "-out="); ok {
				os.WriteFile(out, []byte("plan"), 0o644)
			}
		}
	case "show":
		// The saved plan, as conn3x show -json gives it: in "driftfix" only
		// web1's build changes, putting back what drifted; otherwise also two
		// creates.
		changes := `{"address":"conn3x_command.web__build[\"web1\"]","change":{"actions":["update"]}},{"address":"conn3x_command.web__build[\"web3\"]","change":{"actions":["no-op"]}}`
		if mode != "driftfix" {
			changes += `,{"address":"conn3x_command.web__build[\"web2\"]","change":{"actions":["create"]}},{"address":"conn3x_command.web__deploy[\"web1\"]","change":{"actions":["create"]}}`
		}
		// What the plan's data sources read: web1 and web2's facts, and
		// web1's packages, one of them marked sensitive.
		prior := `{"values":{"root_module":{"resources":[` +
			`{"mode":"data","type":"conn3x_host","index":"web1","values":{"os_id":"rocky","os_version":"10.2","cpus":4,"ssh":[{"host":"10.0.0.1"}],"id":"x"},"sensitive_values":{"ssh":[{}]}},` +
			`{"mode":"data","type":"conn3x_host","index":"web2","values":{"os_id":"ubuntu","os_version":"24.04"},"sensitive_values":{}},` +
			`{"mode":"data","type":"conn3x_command","index":"web1","values":{"stdout":"secret"},"sensitive_values":{}}],` +
			`"child_modules":[{"resources":[{"mode":"data","type":"conn3x_packages","index":"web1","values":{"packages":{"openssl":"3.2.2","hidden":"1"}},"sensitive_values":{"packages":{"hidden":true}}}]}]}}}`
		fmt.Printf(`{"format_version":"1.2","prior_state":%s,"resource_changes":[%s],"resource_drift":[{"address":"conn3x_command.web__build[\"web1\"]"}]}`+"\n", prior, changes)
	case "apply":
		if b, err := os.ReadFile(os.Args[len(os.Args)-1]); err != nil || string(b) != "plan" {
			fmt.Fprintf(out, `{"@level":"error","@message":"Error: no plan file","type":"diagnostic","diagnostic":{"severity":"error","summary":"no plan file","detail":%q}}`+"\n", fmt.Sprint(os.Args, err))
			os.Exit(1)
		}
		if mode == "stale" {
			fmt.Fprintln(out, `{"@level":"error","@message":"Error: Saved plan is stale","type":"diagnostic","diagnostic":{"severity":"error","summary":"Saved plan is stale","detail":"The given plan file can no longer be applied because the state was changed by another operation after the plan was created."}}`)
			os.Exit(1)
		}
		// The checkout's marker says which commit the apply really ran on.
		marker, _ := os.ReadFile("marker.txt")
		fmt.Fprintf(out, `{"@level":"info","@message":"marker %s","type":"conn3x_fake"}`+"\n", strings.TrimSpace(string(marker)))
		// Like conn3x, the apply streams the saved plan's changes first;
		// web1's cleanup is never reached.
		fmt.Fprintln(out, changeLine("web2", "build", "create"))
		fmt.Fprintln(out, changeLine("web1", "build", "update"))
		fmt.Fprintln(out, changeLine("web1", "deploy", "create"))
		fmt.Fprintln(out, changeLine("web1", "cleanup", "create"))
		if mode == "killed" { // the stream just ends, as when conn3x gets SIGKILL
			fmt.Fprintln(out, hookLine("apply_start", "web1", "build", "update", 0))
			os.Exit(137)
		}
		fmt.Fprintln(out, hookLine("apply_start", "web2", "build", "create", 0))
		fmt.Fprintln(out, hookLine("apply_complete", "web2", "build", "create", 5))
		fmt.Fprintln(out, hookLine("apply_complete", "web1", "build", "update", 0))
		fmt.Fprintln(out, hookLine("apply_errored", "web1", "deploy", "create", 2))
		fmt.Fprintln(out, `{"type":"change_summary","@message":"Apply complete! Resources: 1 added, 1 changed, 0 destroyed.","changes":{"add":1,"change":1,"remove":0,"operation":"apply"}}`)
		if report != "" {
			os.WriteFile(report, []byte(`{"format_version":"1","command":"apply","success":true,"hosts":{"web1":{"steps":[]}}}`), 0o600)
		}
	}
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// gitServer makes a bare repo with files on main and serves it over smart
// HTTP with git's own CGI, so a shallow clone works. It returns the clone
// URL and the commit.
func gitServer(t *testing.T, files map[string]string) (string, string) {
	t.Helper()
	work := filepath.Join(t.TempDir(), "work")
	for name, body := range files {
		os.MkdirAll(filepath.Dir(filepath.Join(work, name)), 0o755)
		os.WriteFile(filepath.Join(work, name), []byte(body), 0o644)
	}
	git(t, work, "init", "-q", "-b", "main")
	git(t, work, "add", ".")
	git(t, work, "commit", "-q", "-m", "circuits")
	sha := git(t, work, "rev-parse", "HEAD")
	root := t.TempDir()
	git(t, work, "clone", "-q", "--bare", work, filepath.Join(root, "repo.git"))
	git(t, filepath.Join(root, "repo.git"), "config", "http.receivepack", "true") // so a test can push a second commit
	execPath, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(&cgi.Handler{
		Path: filepath.Join(strings.TrimSpace(string(execPath)), "git-http-backend"),
		Env:  []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"},
	})
	t.Cleanup(srv.Close)
	return srv.URL + "/repo.git", sha
}

// commit adds files to the served repo's main as a new commit and returns
// its SHA.
func commit(t *testing.T, repoURL string, files map[string]string) string {
	t.Helper()
	work := filepath.Join(t.TempDir(), "work2")
	git(t, t.TempDir(), "clone", "-q", repoURL, work)
	for name, body := range files {
		os.WriteFile(filepath.Join(work, name), []byte(body), 0o644)
	}
	git(t, work, "add", ".")
	git(t, work, "commit", "-q", "-m", "more")
	git(t, work, "push", "-q", "origin", "main")
	return git(t, work, "rev-parse", "HEAD")
}

type client struct {
	t    *testing.T
	base string
	*http.Client
}

func newClient(t *testing.T, base string) *client {
	jar, _ := cookiejar.New(nil)
	return &client{t, base, &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (c *client) get(path string) (*http.Response, string) {
	c.t.Helper()
	resp, err := c.Get(c.base + path)
	if err != nil {
		c.t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(body)
}

var csrfRE = regexp.MustCompile(`name="csrf" value="([0-9a-f]+)"`)

func (c *client) csrf(path string) string {
	c.t.Helper()
	_, body := c.get(path)
	m := csrfRE.FindStringSubmatch(body)
	if m == nil {
		c.t.Fatalf("no CSRF token on %s", path)
	}
	return m[1]
}

func (c *client) post(path string, form url.Values) *http.Response {
	c.t.Helper()
	resp, err := c.PostForm(c.base+path, form)
	if err != nil {
		c.t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func (c *client) login(t *testing.T) {
	t.Helper()
	c.loginAs(t, "admin", "pw")
}

func (c *client) loginAs(t *testing.T, name, password string) {
	t.Helper()
	csrf := c.csrf("/login")
	if resp := c.post("/login", url.Values{"csrf": {csrf}, "name": {name}, "password": {password}}); resp.StatusCode != 303 || resp.Header.Get("Location") != "/" {
		t.Fatalf("login as %s: %d %s", name, resp.StatusCode, resp.Header.Get("Location"))
	}
}

func (c *client) createProject(t *testing.T, name, gitURL, path, conn3x, env string) string {
	t.Helper()
	form := url.Values{"csrf": {c.csrf("/")}, "name": {name}, "git_url": {gitURL}, "git_ref": {"main"}, "path": {path}, "conn3x_path": {conn3x}, "env": {env}}
	resp := c.post("/projects", form)
	if resp.StatusCode != 303 || !strings.HasPrefix(resp.Header.Get("Location"), "/projects/") {
		t.Fatalf("create project: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	return resp.Header.Get("Location")
}

// plan starts a plan and reads its event stream to the done event.
func (c *client) plan(t *testing.T, projectPath string) (runPath string, events []string) {
	t.Helper()
	return c.follow(t, projectPath+"/plan")
}

// apply applies a plan run and reads the apply's stream to the done event.
func (c *client) apply(t *testing.T, planPath string) (runPath string, events []string) {
	t.Helper()
	return c.follow(t, planPath+"/apply")
}

// follow posts to a path that starts a run and reads the run's event
// stream to the done event.
func (c *client) follow(t *testing.T, startPath string) (runPath string, events []string) {
	t.Helper()
	runPath, es := c.start(t, startPath)
	defer es.Body.Close()
	sc := bufio.NewScanner(es.Body)
	events, done := readEvents(sc, nil)
	if !done {
		t.Fatalf("stream ended without done: %v", sc.Err())
	}
	return runPath, events
}

// start posts to a path that starts a run and opens the run's stream.
func (c *client) start(t *testing.T, startPath string) (runPath string, es *http.Response) {
	t.Helper()
	resp := c.post(startPath, url.Values{"csrf": {c.csrf("/")}})
	runPath = resp.Header.Get("Location")
	if resp.StatusCode != 303 || !strings.HasPrefix(runPath, "/runs/") {
		t.Fatalf("%s: %d %s", startPath, resp.StatusCode, runPath)
	}
	es, err := c.Get(c.base + runPath + "/events")
	if err != nil {
		t.Fatal(err)
	}
	if ct := es.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("events content-type %q", ct)
	}
	return runPath, es
}

// readEvents reads data lines until the done event, or until one matches
// until. It says whether done was reached.
func readEvents(sc *bufio.Scanner, until func(string) bool) (events []string, done bool) {
	for sc.Scan() {
		if sc.Text() == "event: done" {
			return events, true
		}
		if data, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
			events = append(events, data)
			if until != nil && until(data) {
				return events, false
			}
		}
	}
	return events, false
}

type env struct {
	st     *store.Store
	runner *run.Runner
	data   string
	*client
	srv *Server
	dsn string
}

func setup(t *testing.T) env {
	t.Helper()
	data := t.TempDir()
	dsn := testDSN(t, data)
	st, err := store.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if id, err := st.CreateUser(context.Background(), "admin", "pw"); err != nil || st.SetUser(context.Background(), id, true, false) != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	runner, err := run.New(ctx, st, data)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); runner.Wait() })
	h := New(st, runner)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return env{st, runner, data, newClient(t, srv.URL), h, dsn}
}

func TestPlanFromBrowser(t *testing.T) {
	e := setup(t)
	exe, _ := os.Executable()
	repo, sha := gitServer(t, map[string]string{"circuits/main.tf": "# circuits\n"})

	if resp, _ := e.get("/"); resp.StatusCode != 303 || resp.Header.Get("Location") != "/login" {
		t.Fatalf("signed out: %d", resp.StatusCode)
	}
	e.login(t)
	if resp := e.post("/projects", url.Values{"name": {"x"}}); resp.StatusCode != 403 {
		t.Errorf("POST without CSRF: %d", resp.StatusCode)
	}
	if resp := e.post("/projects", url.Values{"csrf": {e.csrf("/")}, "name": {"x"}, "git_url": {"file:///etc"}}); resp.StatusCode != 400 {
		t.Errorf("file:// URL: %d", resp.StatusCode)
	}

	project := e.createProject(t, "web", repo, "circuits", exe, "CONN3X_FAKE=plan\n")
	runPath, events := e.plan(t, project)
	joined := strings.Join(events, "\n")
	if !strings.Contains(joined, "git clone --depth 1 --branch main") || !strings.Contains(joined, "Conn3x v0.21.0") || !strings.Contains(joined, "Plan: 2 to add") {
		t.Errorf("events:\n%s", joined)
	}
	if strings.Contains(joined, "-limit=") {
		t.Errorf("an unrestricted plan got a host limit:\n%s", joined)
	}
	if rn, err := e.st.Run(context.Background(), 1); err != nil || rn.Limit != "" {
		t.Errorf("unrestricted run limit = %q, %v", rn.Limit, err)
	}

	_, body := e.get(runPath)
	for _, want := range []string{`class="status succeeded"`, "commit", sha[:10], "Conn3x 0.21.0", "<h3>web1</h3>", "<h3>web2</h3>", "box.build", "box.deploy", "2 to add, 1 to change"} {
		if !strings.Contains(body, want) {
			t.Errorf("run page lacks %q", want)
		}
	}
	if strings.Index(body, "<h3>web1</h3>") > strings.Index(body, "<h3>web2</h3>") {
		t.Error("hosts aren't in order")
	}
	if !e.runner.HasFile(context.Background(), runID(t, runPath), "plan.bin") {
		t.Error("plan.bin wasn't kept")
	}

	// A finished run's stream replays and ends at once, from where asked.
	resp, body := e.get(runPath + "/events?after=3")
	if resp.StatusCode != 200 || strings.Contains(body, "id: 3\n") || !strings.Contains(body, "id: 4\n") || !strings.HasSuffix(body, "event: done\ndata: \n\n") {
		t.Errorf("replay:\n%s", body)
	}

	// Edit, then delete, and the runs go too.
	resp = e.post(project, url.Values{"csrf": {e.csrf(project)}, "name": {"web renamed"}, "git_url": {repo}, "conn3x_path": {exe}})
	if resp.StatusCode != 303 {
		t.Errorf("edit: %d", resp.StatusCode)
	}
	if _, body := e.get("/"); !strings.Contains(body, "web renamed") {
		t.Error("rename didn't stick")
	}
	e.post(project+"/delete", url.Values{"csrf": {e.csrf(project)}})
	if resp, _ := e.get(runPath); resp.StatusCode != 404 {
		t.Errorf("run outlived its project: %d", resp.StatusCode)
	}
}

func TestPlanLimit(t *testing.T) {
	e := setup(t)
	exe, _ := os.Executable()
	repo, _ := gitServer(t, map[string]string{"main.tf": "# circuits\n"})
	e.login(t)
	project := e.createProject(t, "web", repo, ".", exe, "CONN3X_FAKE=plan")

	startLimitedPlan := func(pattern string) (string, []string) {
		t.Helper()
		resp := e.post(project+"/plan", url.Values{"csrf": {e.csrf(project)}, "limit": {pattern}})
		runPath := resp.Header.Get("Location")
		if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(runPath, "/runs/") {
			t.Fatalf("plan with limit %q: %d %s", pattern, resp.StatusCode, runPath)
		}
		es, err := e.Get(e.base + runPath + "/events")
		if err != nil {
			t.Fatal(err)
		}
		defer es.Body.Close()
		sc := bufio.NewScanner(es.Body)
		events, done := readEvents(sc, nil)
		if !done {
			t.Fatalf("plan stream ended without done: %v", sc.Err())
		}
		return runPath, events
	}

	var lastPlanPath string
	var lastPlanID int64
	for _, pattern := range []string{"web*", "web1 -destroy", " web3 "} {
		runPath, events := startLimitedPlan(pattern)
		want := strings.TrimSpace(pattern)
		wantCmd := fmt.Sprintf("conn3x plan -input=false -no-color -out=plan.bin -limit=%q", want)
		if joined := strings.Join(events, "\n"); !strings.Contains(joined, wantCmd) {
			t.Errorf("plan did not log quoted -limit argument %q:\n%s", wantCmd, joined)
		} else if strings.Contains(joined, " -limit="+want) {
			t.Errorf("plan logged unquoted -limit=%s:\n%s", want, joined)
		} else if !strings.Contains(joined, `arguments ["-json","-input=false","-no-color","-out=plan.bin","-limit=`+want+`"]`) {
			t.Errorf("limit %q was not passed as one argument:\n%s", want, joined)
		}
		runID, _ := strconv.ParseInt(strings.TrimPrefix(runPath, "/runs/"), 10, 64)
		rn, err := e.st.Run(context.Background(), runID)
		if err != nil || rn.Limit != want {
			t.Errorf("stored run limit = %q, %v; want %q", rn.Limit, err, want)
		}
		in, err := e.st.RunEventInput(context.Background(), runID)
		if err != nil || in.Limit != want {
			t.Errorf("run input limit = %q, %v; want %q", in.Limit, err, want)
		}
		if _, body := e.get(runPath); !strings.Contains(body, "Limited to <code>"+want+"</code>") {
			t.Errorf("run page omits %q:\n%s", want, body)
		} else if apply := strings.Index(body, `action="`+runPath+`/apply"`); apply >= 0 && strings.Index(body, "Limited to") > apply {
			t.Errorf("run page shows Apply before its host limit %q:\n%s", want, body)
		}
		lastPlanPath = runPath
		lastPlanID = runID
	}

	applyPath, _ := e.apply(t, lastPlanPath)
	applyID, _ := strconv.ParseInt(strings.TrimPrefix(applyPath, "/runs/"), 10, 64)
	applyRun, err := e.st.Run(context.Background(), applyID)
	if err != nil || applyRun.Limit != "web3" {
		t.Errorf("applied run limit = %q, %v; want %q", applyRun.Limit, err, "web3")
	}
	if _, body := e.get(applyPath); !strings.Contains(body, "Limited to <code>web3</code>") {
		t.Errorf("apply page omits host limit:\n%s", body)
	}

	_, history := e.get("/runs")
	for _, want := range []string{"<code>web3</code>", "<code>web*</code>"} {
		if !strings.Contains(history, want) {
			t.Errorf("run history omits %q:\n%s", want, history)
		}
	}
	if applyRow := regexp.MustCompile(fmt.Sprintf(`(?s)apply of %d.*?<td><code>web3</code></td>`, lastPlanID)); !applyRow.MatchString(history) {
		t.Errorf("run history omits host limit on apply row:\n%s", history)
	}

	unlimitedPath, _ := startLimitedPlan("")
	unlimitedID, _ := strconv.ParseInt(strings.TrimPrefix(unlimitedPath, "/runs/"), 10, 64)
	_, projectPage := e.get(project)
	for _, want := range []string{"<th>Limit</th>", "<code>web3</code>", "<code>web*</code>"} {
		if !strings.Contains(projectPage, want) {
			t.Errorf("project run list omits %q:\n%s", want, projectPage)
		}
	}
	if applyRow := regexp.MustCompile(fmt.Sprintf(`(?s)apply of %d.*?<td><code>web3</code></td>`, lastPlanID)); !applyRow.MatchString(projectPage) {
		t.Errorf("project run list omits host limit on apply row:\n%s", projectPage)
	}
	if unlimitedRow := regexp.MustCompile(fmt.Sprintf(`<tr><td><a href="/runs/%d">%d</a></td><td>plan</td><td class="status succeeded">succeeded</td><td></td>`, unlimitedID, unlimitedID)); !unlimitedRow.MatchString(projectPage) {
		t.Errorf("project run list shows a limit on unlimited run %d:\n%s", unlimitedID, projectPage)
	}
	audit := strings.Join(auditLines(t, e.st), "\n")
	for _, want := range []string{`limited to "web3"`, `limited to "web*"`, fmt.Sprintf(`apply run %d, of plan %d, limited to "web3"`, applyID, lastPlanID)} {
		if !strings.Contains(audit, want) {
			t.Errorf("audit log omits %q:\n%s", want, audit)
		}
	}
	_, auditPage := e.get("/audit")
	for _, want := range []string{"limited to", "web3", "web*"} {
		if !strings.Contains(auditPage, want) {
			t.Errorf("audit page omits %q:\n%s", want, auditPage)
		}
	}

	ghostPath, _ := startLimitedPlan("ghost")
	ghostID, _ := strconv.ParseInt(strings.TrimPrefix(ghostPath, "/runs/"), 10, 64)
	ghostRun, err := e.st.Run(context.Background(), ghostID)
	if err != nil || ghostRun.Status != store.StatusFailed || !strings.Contains(ghostRun.Error, "the host limit matched no host in this project, so nothing was planned") || strings.Contains(strings.ToLower(ghostRun.Error), "alert") {
		t.Errorf("unmatched plan run = %+v, %v", ghostRun, err)
	}
	if _, body := e.get(ghostPath); strings.Contains(strings.ToLower(body), "alert") || !strings.Contains(body, "the host limit matched no host in this project, so nothing was planned") {
		t.Errorf("unmatched plan page has wrong message:\n%s", body)
	}

	partialPath, partialEvents := startLimitedPlan("web1,=phantom")
	partialID, _ := strconv.ParseInt(strings.TrimPrefix(partialPath, "/runs/"), 10, 64)
	partialRun, err := e.st.Run(context.Background(), partialID)
	if err != nil || partialRun.Status != store.StatusSucceeded {
		t.Errorf("partial plan run = %+v, %v", partialRun, err)
	}
	if joined := strings.Join(partialEvents, "\n"); !strings.Contains(joined, "The host limit names hosts this project doesn't have: phantom") || strings.Contains(strings.ToLower(joined), "alert") {
		t.Errorf("partial plan log has wrong message:\n%s", joined)
	}

	for pattern, message := range map[string]string{
		"web[":                    "invalid glob",
		"~(":                      "invalid regular expression",
		"-web3":                   "start with -",
		"web\n3":                  "control characters",
		"web\u202e1":              "non-printable characters",
		"\xff":                    "valid UTF-8",
		strings.Repeat("x", 1025): "longer than 1024 characters",
	} {
		resp, err := e.PostForm(e.base+project+"/plan", url.Values{"csrf": {e.csrf(project)}, "limit": {pattern}})
		if err != nil {
			t.Fatal(err)
		}
		bodyBytes, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		body := string(bodyBytes)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("invalid limit %q: status %d, want 400", pattern, resp.StatusCode)
		}
		if !strings.Contains(body, `name="limit"`) {
			t.Errorf("form did not show the limit field for %q:\n%s", pattern, body)
		}
		if !strings.ContainsAny(pattern, "\r\n\t") && !strings.Contains(body, `value="`+strings.TrimSpace(pattern)+`"`) {
			t.Errorf("form did not preserve invalid limit %q:\n%s", pattern, body)
		}
		if !strings.Contains(body, `class="error"`) {
			t.Errorf("form did not show a validation error for %q:\n%s", pattern, body)
		}
		if !strings.Contains(body, message) {
			t.Errorf("form error for %q does not explain the problem %q:\n%s", pattern, message, body)
		}
	}
}

func TestApplyFromBrowser(t *testing.T) {
	e := setup(t)
	exe, _ := os.Executable()
	repo, sha1 := gitServer(t, map[string]string{"circuits/main.tf": "# circuits\n", "circuits/marker.txt": "one\n"})
	e.login(t)
	project := e.createProject(t, "web", repo, "circuits", exe, "CONN3X_FAKE=plan\n")

	// A finished plan with changes offers Apply.
	planPath, _ := e.plan(t, project)
	if _, body := e.get(planPath); !strings.Contains(body, `action="`+planPath+`/apply"`) || strings.Contains(body, "/cancel") ||
		strings.Contains(body, "not reached") || strings.Contains(body, "started, not finished") {
		t.Errorf("plan page:\n%s", body)
	}

	// The branch moves on; the apply still runs the plan's commit.
	sha2 := commit(t, repo, map[string]string{"circuits/marker.txt": "two\n"})
	applyPath, events := e.apply(t, planPath)
	joined := strings.Join(events, "\n")
	for _, want := range []string{"git fetch --depth 1 origin " + sha1, "at commit " + sha1, "marker one", "conn3x apply -input=false -no-color -report=report.json plan.bin (plan 1)", "web2 build", "Apply complete"} {
		if !strings.Contains(joined, want) {
			t.Errorf("apply events lack %q:\n%s", want, joined)
		}
	}
	rn, _ := e.st.Run(context.Background(), 2)
	if rn.Kind != "apply" || rn.Status != store.StatusSucceeded || rn.CommitSHA != sha1 || rn.CommitSHA == sha2 || rn.PlanRunID.Int64 != 1 || !rn.ApprovedAt.Valid || rn.ApprovedByName.String != "admin" {
		t.Errorf("apply run %+v", rn)
	}
	_, body := e.get(applyPath)
	for _, want := range []string{"<h1>Apply 2", `class="status succeeded"`, "started by admin", `<a href="/runs/1">plan 1</a>`, "approved by admin",
		`<h3>web1 <span class="failed">failed</span></h3>`, `<h3>web2 <span class="succeeded">ok</span></h3>`, `href="/runs/2/report"`,
		`<span class="succeeded">ok</span> <small>5s</small>`, `<span class="succeeded">ok</span> <small>&lt;1s</small>`, `<span class="failed">failed</span> <small>2s</small>`, "<strong>Apply:</strong> 1 added, 1 changed, 0 destroyed."} {
		if !strings.Contains(body, want) {
			t.Errorf("apply page lacks %q", want)
		}
	}
	if strings.Contains(body, "/apply\"") || strings.Contains(body, "No changes") || strings.Contains(body, "started, not finished") {
		t.Errorf("apply page offers Apply, says no changes or has a step left running:\n%s", body)
	}
	// One row per step, the result's; the step never reached says so (conn3x-ui#113).
	for step, n := range map[string]int{"box.build": 2, "box.deploy": 1, "box.cleanup": 1} {
		if got := strings.Count(body, `<td class="act">`+step+`</td>`); got != n {
			t.Errorf("apply page has %d %s rows, want %d:\n%s", got, step, n, body)
		}
	}
	if !strings.Contains(body, `<td class="act">box.cleanup</td><td class="act">create</td>
        <td><small>not reached</small></td>`) {
		t.Errorf("apply page doesn't mark the unreached step:\n%s", body)
	}

	resp, report := e.get(applyPath + "/report")
	if resp.StatusCode != 200 || !strings.Contains(report, `"format_version":"1"`) || !strings.Contains(resp.Header.Get("Content-Disposition"), "run-2-report.json") {
		t.Errorf("report: %d %v %s", resp.StatusCode, resp.Header, report)
	}
	if resp, _ := e.get(planPath + "/report"); resp.StatusCode != 404 {
		t.Errorf("a plan's report: %d", resp.StatusCode)
	}

	// Applied once, the plan can't be applied again.
	if _, body := e.get(planPath); strings.Contains(body, "/apply\"") {
		t.Error("applied plan still offers Apply")
	}
	if resp := e.post(planPath+"/apply", url.Values{"csrf": {e.csrf("/")}}); resp.StatusCode != 409 {
		t.Errorf("second apply: %d", resp.StatusCode)
	}

	// A newer plan retires an older one.
	plan3, _ := e.plan(t, project)
	plan4, _ := e.plan(t, project)
	if resp := e.post(plan3+"/apply", url.Values{"csrf": {e.csrf("/")}}); resp.StatusCode != 409 {
		t.Errorf("apply of a superseded plan: %d", resp.StatusCode)
	}
	if _, body := e.get(plan3); strings.Contains(body, "/apply\"") {
		t.Error("superseded plan still offers Apply")
	}
	if _, body := e.get(plan4); !strings.Contains(body, `action="`+plan4+`/apply"`) {
		t.Error("newest plan doesn't offer Apply")
	}
	if resp := e.post(plan4+"/apply", url.Values{}); resp.StatusCode != 403 {
		t.Errorf("apply without CSRF: %d", resp.StatusCode)
	}
	if _, body := e.get(project); !strings.Contains(body, "<td>apply of 1</td>") {
		t.Errorf("project page lacks the apply:\n%s", body)
	}
}

// A step running when conn3x was hard-killed started, and may have changed
// the host: it says so, and isn't called not reached (conn3x-ui#113).
func TestApplyKilledMidStep(t *testing.T) {
	e := setup(t)
	exe, _ := os.Executable()
	repo, _ := gitServer(t, map[string]string{"main.tf": "# circuits\n"})
	e.login(t)
	project := e.createProject(t, "web", repo, ".", exe, "CONN3X_FAKE=killed")
	planPath, _ := e.plan(t, project)
	applyPath, _ := e.apply(t, planPath)
	_, body := e.get(applyPath)
	for step, n := range map[string]int{"box.build": 2, "box.deploy": 1, "box.cleanup": 1} {
		if got := strings.Count(body, `<td class="act">`+step+`</td>`); got != n {
			t.Errorf("apply page has %d %s rows, want %d:\n%s", got, step, n, body)
		}
	}
	// web1's build started; web2's build, web1's deploy and cleanup didn't.
	if !strings.Contains(body, `<td class="act">box.build</td><td class="act">update</td>
        <td><small>started, not finished</small></td>`) ||
		strings.Count(body, "started, not finished") != 1 || strings.Count(body, "not reached") != 3 {
		t.Errorf("apply page marks:\n%s", body)
	}
}

func TestHistory(t *testing.T) {
	e := setup(t)
	exe, _ := os.Executable()
	repo, sha := gitServer(t, map[string]string{"main.tf": "# circuits\n"})
	e.login(t)
	web := e.createProject(t, "web", repo, ".", exe, "CONN3X_FAKE=plan")
	planPath, _ := e.plan(t, web)
	e.apply(t, planPath)
	e.plan(t, e.createProject(t, "db", repo, ".", exe, "CONN3X_FAKE=local"))

	_, body := e.get("/")
	if !strings.Contains(body, `<a href="/runs">Runs</a>`) {
		t.Error("no Runs link")
	}
	_, body = e.get("/runs")
	for _, want := range []string{`<a href="/runs/3">3</a>`, `<a href="/runs/2">2</a>`, `<a href="/runs/1">1</a>`, ">db</a>", ">web</a>", "apply of 1", "<td>admin</td>", sha[:10], "0.21.0"} {
		if !strings.Contains(body, want) {
			t.Errorf("history lacks %q:\n%s", want, body)
		}
	}
	if strings.Index(body, `"/runs/3"`) > strings.Index(body, `"/runs/1"`) {
		t.Error("history isn't newest first")
	}
	for query, want := range map[string][]string{
		"?status=failed":                {"3"},
		"?project=" + path.Base(web):    {"2", "1"},
		"?host=web1":                    {"2", "1"},
		"?host=web1&status=succeeded&x": {"2", "1"},
		"?host=nowhere":                 nil,
	} {
		_, body := e.get("/runs" + query)
		for _, n := range []string{"1", "2", "3"} {
			if got := strings.Contains(body, `<a href="/runs/`+n+`">`); got != slices.Contains(want, n) {
				t.Errorf("%s: run %s listed %v:\n%s", query, n, got, body)
			}
		}
	}
	if _, body := e.get("/runs?host=web1"); !strings.Contains(body, "<th>On web1</th>") || !strings.Contains(body, "<td>failed</td>") || !strings.Contains(body, "<td>changes</td>") {
		t.Errorf("host outcomes:\n%s", body)
	}
}

func TestStalePlanRefused(t *testing.T) {
	e := setup(t)
	exe, _ := os.Executable()
	repo, _ := gitServer(t, map[string]string{"main.tf": "# circuits\n"})
	e.login(t)
	planPath, _ := e.plan(t, e.createProject(t, "web", repo, ".", exe, "CONN3X_FAKE=stale"))
	applyPath, events := e.apply(t, planPath)
	if _, body := e.get(applyPath); !strings.Contains(body, `class="status failed"`) || !strings.Contains(body, "Saved plan is stale") || !strings.Contains(body, "state was changed by another operation") {
		t.Errorf("apply page:\n%s\n%s", body, strings.Join(events, "\n"))
	}
}

func TestCancel(t *testing.T) {
	e := setup(t)
	exe, _ := os.Executable()
	repo, _ := gitServer(t, map[string]string{"main.tf": "# circuits\n"})
	e.login(t)
	project := e.createProject(t, "web", repo, ".", exe, "CONN3X_FAKE=hang")
	runPath, es := e.start(t, project+"/plan")
	defer es.Body.Close()
	sc := bufio.NewScanner(es.Body)
	versions := 0 // init prints one, then the hanging plan prints one
	if _, done := readEvents(sc, func(s string) bool { versions += strings.Count(s, "Conn3x v0.21.0"); return versions == 2 }); done {
		t.Fatal("plan finished on its own")
	}
	if _, body := e.get(runPath); !strings.Contains(body, `action="`+runPath+`/cancel"`) {
		t.Errorf("running plan has no Cancel:\n%s", body)
	}
	if resp := e.post(runPath+"/cancel", url.Values{"csrf": {e.csrf("/")}}); resp.StatusCode != 303 {
		t.Errorf("cancel: %d", resp.StatusCode)
	}
	events, done := readEvents(sc, nil)
	if !done {
		t.Fatalf("stream ended without done: %v", sc.Err())
	}
	rn, _ := e.st.Run(context.Background(), 1)
	if rn.Status != store.StatusCancelled || !rn.Finished() {
		t.Errorf("run %+v\n%s", rn, strings.Join(events, "\n"))
	}
	joined := strings.Join(events, "\n")
	if !strings.Contains(joined, "Interrupted") || !strings.Contains(joined, "Cancelled") {
		t.Errorf("events:\n%s", joined)
	}
	if _, body := e.get(runPath); !strings.Contains(body, `class="status cancelled"`) || strings.Contains(body, "/cancel\"") {
		t.Errorf("cancelled page:\n%s", body)
	}
	if resp := e.post(runPath+"/cancel", url.Values{"csrf": {e.csrf("/")}}); resp.StatusCode != 409 {
		t.Errorf("cancel of a finished run: %d", resp.StatusCode)
	}
	if got := auditLines(t, e.st); !slices.Contains(got, "admin web cancel run 1") {
		t.Errorf("audit log lacks the cancel:\n%s", strings.Join(got, "\n"))
	}
}

// Cancel leaves the running steps to finish and offers Stop now, which
// sends the second interrupt.
func TestStopNow(t *testing.T) {
	e := setup(t)
	exe, _ := os.Executable()
	repo, _ := gitServer(t, map[string]string{"main.tf": "# circuits\n"})
	e.login(t)
	project := e.createProject(t, "web", repo, ".", exe, "CONN3X_FAKE=finishing")
	runPath, es := e.start(t, project+"/plan")
	defer es.Body.Close()
	sc := bufio.NewScanner(es.Body)
	versions := 0
	if _, done := readEvents(sc, func(s string) bool { versions += strings.Count(s, "Conn3x v0.21.0"); return versions == 2 }); done {
		t.Fatal("plan finished on its own")
	}
	if _, body := e.get(runPath); strings.Contains(body, `action="`+runPath+`/stop"`) {
		t.Errorf("Stop now before Cancel:\n%s", body)
	}
	if resp := e.post(runPath+"/cancel", url.Values{"csrf": {e.csrf("/")}}); resp.StatusCode != 303 {
		t.Fatalf("cancel: %d", resp.StatusCode)
	}
	if _, done := readEvents(sc, func(s string) bool { return strings.Contains(s, "first interrupt") }); done {
		t.Fatal("the first interrupt ended the run")
	}
	_, body := e.get(runPath + "/status")
	if !strings.Contains(body, "<strong>Cancelled: running steps are finishing.</strong>") || !strings.Contains(body, `action="`+runPath+`/stop"`) || strings.Contains(body, `action="`+runPath+`/cancel"`) {
		t.Errorf("status while finishing:\n%s", body)
	}
	if resp := e.post(runPath+"/stop", url.Values{}); resp.StatusCode != 403 {
		t.Errorf("Stop now without CSRF: %d", resp.StatusCode)
	}
	if resp := e.post(runPath+"/stop", url.Values{"csrf": {e.csrf("/")}}); resp.StatusCode != 303 {
		t.Errorf("stop now: %d", resp.StatusCode)
	}
	events, done := readEvents(sc, nil)
	if !done {
		t.Fatalf("stream ended without done: %v", sc.Err())
	}
	joined := strings.Join(events, "\n")
	if rn, _ := e.st.Run(context.Background(), 1); rn.Status != store.StatusCancelled {
		t.Errorf("run %+v\n%s", rn, joined)
	}
	if !strings.Contains(joined, "Interrupted") || !strings.Contains(joined, "Stop now: Conn3x kills") {
		t.Errorf("events:\n%s", joined)
	}
	if _, body := e.get(runPath); strings.Contains(body, "/stop\"") || strings.Contains(body, "<strong>Cancelled") {
		t.Errorf("finished page:\n%s", body)
	}
	if resp := e.post(runPath+"/stop", url.Values{"csrf": {e.csrf("/")}}); resp.StatusCode != 409 {
		t.Errorf("Stop now of a finished run: %d", resp.StatusCode)
	}
	if got := auditLines(t, e.st); !slices.Contains(got, "admin web cancel run 1") || !slices.Contains(got, "admin web stop now run 1") {
		t.Errorf("audit log:\n%s", strings.Join(got, "\n"))
	}
}

func TestCredentials(t *testing.T) {
	e := setup(t)
	exe, _ := os.Executable()
	repo, _ := gitServer(t, map[string]string{"main.tf": "# circuits\n"})
	e.login(t)
	project := e.createProject(t, "creds", repo, ".", exe, "CONN3X_FAKE=creds")
	const sshKey, token = "-----BEGIN KEY-----\nAAAAsecretline\n-----END KEY-----", "tok-Very$ecret-123"
	add := func(name, kind, value string) *http.Response {
		return e.post(project+"/credentials", url.Values{"csrf": {e.csrf(project)}, "name": {name}, "kind": {kind}, "value": {value}})
	}

	// Without a key there's no form, the page says how to make one, and a
	// save is refused.
	if _, body := e.get(project); !strings.Contains(body, "openssl rand -base64 32") || strings.Contains(body, `name="value"`) {
		t.Errorf("project page without a key:\n%s", body)
	}
	if resp := add("API_TOKEN", "env", token); resp.StatusCode != 400 {
		t.Errorf("save without a key: %d", resp.StatusCode)
	}

	key := make([]byte, 32)
	rand.Read(key)
	e.st.SetKey(key)
	if resp := e.post(project+"/credentials", url.Values{"name": {"API_TOKEN"}, "kind": {"env"}, "value": {token}}); resp.StatusCode != 403 {
		t.Errorf("save without CSRF: %d", resp.StatusCode)
	}
	if resp := add("ssh_key", "file", strings.ReplaceAll(sshKey, "\n", "\r\n")); resp.StatusCode != 303 {
		t.Fatalf("save file: %d", resp.StatusCode)
	}
	if resp := add("API_TOKEN", "env", token+"\r\n"); resp.StatusCode != 303 {
		t.Fatalf("save env: %d", resp.StatusCode)
	}
	resp, err := e.PostForm(e.base+project+"/credentials", url.Values{"csrf": {e.csrf(project)}, "name": {"bad-name"}, "kind": {"env"}, "value": {token}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 400 || strings.Contains(string(body), token) {
		t.Errorf("bad name: %d, and the value came back: %v", resp.StatusCode, strings.Contains(string(body), token))
	}
	_, page := e.get(project)
	for _, want := range []string{"ssh_key", "$CONN3X_CRED_SSH_KEY", "API_TOKEN"} {
		if !strings.Contains(page, want) {
			t.Errorf("project page lacks %q", want)
		}
	}
	if strings.Contains(page, "AAAAsecretline") || strings.Contains(page, token) {
		t.Error("project page shows a saved value")
	}

	// The run gets them, and its log, its stored lines and its error don't.
	runPath, events := e.plan(t, project)
	joined := strings.Join(events, "\n")
	if strings.Contains(joined, "AAAAsecretline") || strings.Contains(joined, token) || !strings.Contains(joined, "token <hidden>") ||
		!strings.Contains(joined, "stderr: split <hidden>") || !strings.Contains(joined, "\nsplit <hidden>") {
		t.Errorf("events:\n%s", joined)
	}
	m := regexp.MustCompile(`file (\S+) (\S+) (\S+) <hidden>`).FindStringSubmatch(joined)
	if m == nil || m[2] != "-rw-------" || m[3] != "-rwx------" {
		t.Fatalf("file credential: %q in\n%s", m, joined)
	}
	if _, err := os.Stat(filepath.Dir(m[1])); !os.IsNotExist(err) {
		t.Errorf("credentials directory outlived the run: %v", err)
	}
	rn, _ := e.st.Run(context.Background(), runID(t, runPath))
	lines, _, _ := e.st.Events(context.Background(), rn.ID)
	stored := string(slices.Concat(lines...))
	if strings.Contains(stored, "AAAAsecret") || strings.Contains(stored, token) || strings.Contains(stored, token[4:]) || strings.Contains(rn.Error, token) || !strings.Contains(rn.Error, "bad token <hidden>") {
		t.Errorf("stored lines or error hold a secret: %q", rn.Error)
	}
	if _, page := e.get(runPath); strings.Contains(page, token) || strings.Contains(page, token[4:]) || !strings.Contains(page, "split &lt;hidden&gt;") {
		t.Errorf("run page shows a secret:\n%s", page)
	}

	e.post(project+"/credentials/API_TOKEN/delete", url.Values{"csrf": {e.csrf(project)}})
	if _, page := e.get(project); strings.Contains(page, "API_TOKEN") {
		t.Error("deleted credential still listed")
	}
}

func runID(t *testing.T, runPath string) int64 {
	t.Helper()
	n, err := strconv.ParseInt(path.Base(runPath), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestLocalStateRefused(t *testing.T) {
	e := setup(t)
	exe, _ := os.Executable()
	repo, _ := gitServer(t, map[string]string{"main.tf": "# no backend\n"})
	e.login(t)
	runPath, events := e.plan(t, e.createProject(t, "lab", repo, ".", exe, "CONN3X_FAKE=local"))
	_, body := e.get(runPath)
	if !strings.Contains(body, `class="status failed"`) || !strings.Contains(body, "needs a remote backend") {
		t.Errorf("run page:\n%s", body)
	}
	if !strings.Contains(strings.Join(events, "\n"), "needs a remote backend") {
		t.Errorf("events:\n%s", strings.Join(events, "\n"))
	}
}

func TestBadCloneFails(t *testing.T) {
	e := setup(t)
	e.login(t)
	runPath, _ := e.plan(t, e.createProject(t, "gone", "http://127.0.0.1:9/nothing.git", ".", "conn3x", ""))
	if _, body := e.get(runPath); !strings.Contains(body, `class="status failed"`) || !strings.Contains(body, "git clone") {
		t.Errorf("run page:\n%s", body)
	}
}

// TestRealConn3x plans a real configuration with the conn3x binary CONN3X_BIN
// names: one with an http backend, served from memory here, and one with
// local state, which is refused.
func TestRealConn3x(t *testing.T) {
	bin := os.Getenv("CONN3X_BIN")
	if bin == "" {
		t.Skip("CONN3X_BIN not set")
	}
	var mu sync.Mutex
	var state []byte
	stateSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			if state == nil {
				w.WriteHeader(404)
				return
			}
			w.Write(state)
		case http.MethodPost:
			state, _ = io.ReadAll(r.Body)
		}
	}))
	defer stateSrv.Close()
	repo, _ := gitServer(t, map[string]string{
		"remote/main.tf": fmt.Sprintf("terraform {\n  backend \"http\" {\n    address = %q\n  }\n}\nresource \"terraform_data\" \"hello\" { input = \"world\" }\n", stateSrv.URL+"/state"),
		"local/main.tf":  "output \"hello\" { value = \"world\" }\n",
	})
	e := setup(t)
	e.login(t)

	runPath, events := e.plan(t, e.createProject(t, "remote", repo, "remote", bin, ""))
	rn, _ := e.st.Run(context.Background(), 1)
	if rn.Status != store.StatusSucceeded || rn.Conn3xVersion == "" {
		t.Errorf("remote run %+v:\n%s", rn, strings.Join(events, "\n"))
	}
	if _, body := e.get(runPath); !strings.Contains(body, "1 to add") || !strings.Contains(body, `action="`+runPath+`/apply"`) {
		t.Errorf("run page:\n%s", body)
	}
	if !e.runner.HasFile(context.Background(), 1, "plan.bin") {
		t.Error("no saved plan")
	}
	applyPath, events := e.apply(t, runPath)
	rn, _ = e.st.Run(context.Background(), 2)
	if rn.Status != store.StatusSucceeded || rn.PlanRunID.Int64 != 1 {
		t.Errorf("apply run %+v:\n%s", rn, strings.Join(events, "\n"))
	}
	if _, body := e.get(applyPath); !strings.Contains(body, "1 added") || !strings.Contains(body, `<span class="succeeded">ok</span>`) {
		t.Errorf("apply page:\n%s", body)
	}
	if state == nil {
		t.Error("the apply wrote no state")
	}
	if b, err := e.runner.RunFile(context.Background(), 2, "report.json"); err != nil || !strings.Contains(string(b), "format_version") {
		t.Errorf("report: %v %s", err, b)
	}
	if resp := e.post(runPath+"/apply", url.Values{"csrf": {e.csrf("/")}}); resp.StatusCode != 409 {
		t.Errorf("second apply: %d", resp.StatusCode)
	}

	_, events = e.plan(t, e.createProject(t, "local", repo, "local", bin, ""))
	rn, _ = e.st.Run(context.Background(), 3)
	if rn.Status != store.StatusFailed || !strings.Contains(rn.Error, "remote backend") {
		t.Errorf("local run %+v:\n%s", rn, strings.Join(events, "\n"))
	}
}

func TestLineText(t *testing.T) {
	d, _ := json.Marshal(map[string]any{"@message": "Error: x", "diagnostic": map[string]string{"detail": "why"}})
	if got := lineText(d); got != "Error: x\nwhy" {
		t.Errorf("%q", got)
	}
	if got := lineText([]byte("panic: boom")); got != "panic: boom" {
		t.Errorf("%q", got)
	}
	d, _ = json.Marshal(map[string]any{"@message": "\x1b[1mError:\x1b[0m x", "diagnostic": map[string]string{"detail": "see \x1b]8;;https://example.com\x1b\\docs\x1b]8;;\x1b\\"}})
	if got := lineText(d); got != "Error: x\nsee docs" {
		t.Errorf("%q", got)
	}
	if got := lineText([]byte("\x1b[31mpanic: boom\x1b[0m")); got != "panic: boom" {
		t.Errorf("%q", got)
	}
}

// A run stored before -no-color, with escapes in its lines, reads cleanly
// on the run page and in its stream, and no escape reaches either.
func TestOldRunOutputShownClean(t *testing.T) {
	e := setup(t)
	e.login(t)
	ctx := context.Background()
	path := e.createProject(t, "old", "https://example.invalid/repo", "", "", "")
	projectID, err := strconv.ParseInt(strings.TrimPrefix(path, "/projects/"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	runID, err := e.st.CreateRun(ctx, projectID, store.KindPlan, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.StartRun(ctx, runID); err != nil {
		t.Fatal(err)
	}
	link, _ := json.Marshal(map[string]any{"type": "conn3x_ui", "@message": "stderr: \x1b]8;;javascript:alert(1)\x1b\\<b>x</b>\x1b]8;;\x1b\\ \x1b[1"})
	for _, l := range [][]byte{
		[]byte(`{"type":"conn3x_ui","@message":"stderr: \u001b[31m│\u001b[0m \u001b[0m\u001b[1m\u001b[31mError: x"}`),
		link,
		[]byte("\x1b[1mpanic: boom\x1b[0m"),
	} {
		if _, err := e.st.AppendEvent(ctx, runID, l); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.st.FinishRun(ctx, runID, store.StatusFailed, "\x1b[31mconn3x exited 1: boom\x1b[0m"); err != nil {
		t.Fatal(err)
	}
	runPath := "/runs/" + strconv.FormatInt(runID, 10)
	_, page := e.get(runPath)
	_, stream := e.get(runPath + "/events")
	for name, body := range map[string]string{"page": page, "stream": stream} {
		if strings.IndexByte(body, 0x1b) >= 0 || strings.Contains(body, "javascript:") {
			t.Errorf("%s holds an escape or its link:\n%q", name, body)
		}
		for _, want := range []string{"stderr: │ Error: x", "panic: boom"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s lacks %q:\n%s", name, want, body)
			}
		}
	}
	if !strings.Contains(page, `<p class="error">conn3x exited 1: boom</p>`) {
		t.Errorf("page doesn't show the error plainly:\n%s", page)
	}
	// The stream is text the page appends as text; the page escapes it.
	if strings.Contains(page, "<b>") || !strings.Contains(page, "stderr: &lt;b&gt;x&lt;/b&gt;") {
		t.Errorf("page doesn't escape the link text:\n%s", page)
	}
}

// A CR in a run's output, alone or in a CRLF, ends an SSE line as LF
// does, so it mustn't let output start event, id or retry fields of its
// own: the stream carries it as data lines, and the real done event and
// ids are the only ones (#138).
func TestRunStreamCarriesCRAsData(t *testing.T) {
	e := setup(t)
	e.login(t)
	ctx := context.Background()
	path := e.createProject(t, "cr", "https://example.invalid/repo", "", "", "")
	projectID, err := strconv.ParseInt(strings.TrimPrefix(path, "/projects/"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	runID, err := e.st.CreateRun(ctx, projectID, store.KindPlan, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.StartRun(ctx, runID); err != nil {
		t.Fatal(err)
	}
	msg, _ := json.Marshal(map[string]any{"type": "conn3x_ui", "@message": "stderr: a\rid: 77\rretry: 1"})
	for _, l := range [][]byte{
		[]byte("\revent: done\rdata: x\r\r"),
		[]byte("id: 99\r\rid: 99\r\n"),
		msg,
		[]byte("10%\r\n20%\r30%"),
	} {
		if _, err := e.st.AppendEvent(ctx, runID, l); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.st.FinishRun(ctx, runID, store.StatusSucceeded, ""); err != nil {
		t.Fatal(err)
	}
	runPath := "/runs/" + strconv.FormatInt(runID, 10)

	// fields reads the stream as a browser does: CRLF, CR and LF all end
	// a line, and a field is its name up to the first colon.
	fields := func(lastID string) (names, ids, data []string, body string) {
		t.Helper()
		req, _ := http.NewRequest("GET", e.base+runPath+"/events", nil)
		if lastID != "" {
			req.Header.Set("Last-Event-ID", lastID)
		}
		resp, err := e.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		body = string(b)
		for _, l := range regexp.MustCompile(`\r\n|\r|\n`).Split(body, -1) {
			if l == "" {
				continue
			}
			name, value, _ := strings.Cut(l, ":")
			value = strings.TrimPrefix(value, " ")
			names = append(names, name)
			switch name {
			case "id":
				ids = append(ids, value)
			case "data":
				data = append(data, value)
			}
		}
		return names, ids, data, body
	}

	names, ids, data, body := fields("")
	events := 0
	for _, n := range names {
		switch n {
		case "event":
			events++
		case "id", "data":
		default:
			t.Errorf("stream has a %q field:\n%q", n, body)
		}
	}
	if events != 1 || !strings.HasSuffix(body, "event: done\ndata: \n\n") {
		t.Errorf("stream doesn't end with the one real done event:\n%q", body)
	}
	if want := []string{"1", "2", "3", "4"}; !slices.Equal(ids, want) {
		t.Errorf("ids = %q, want %q:\n%q", ids, want, body)
	}
	for _, want := range []string{"event: done", "data: x", "id: 99", "id: 77", "retry: 1", "10%", "20%", "30%"} {
		if !slices.Contains(data, want) {
			t.Errorf("data lacks %q: %q", want, data)
		}
	}
	// Progress output is a data line per step, with no CR left over.
	if strings.Contains(body, "\r") || !strings.Contains(body, "id: 4\ndata: 10%\ndata: 20%\ndata: 30%\n\n") {
		t.Errorf("progress isn't separate data lines:\n%q", body)
	}

	// Resuming after line 2 gives lines 3 and 4, whatever line 2 held.
	if _, ids, _, body := fields("2"); !slices.Equal(ids, []string{"3", "4"}) {
		t.Errorf("resume after 2: ids = %q:\n%q", ids, body)
	}
}

func TestPagesCantBeFramed(t *testing.T) {
	e := setup(t)
	resp, err := e.Get(e.base + "/login")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("X-Frame-Options") != "DENY" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Errorf("headers %v", resp.Header)
	}
}

func TestDriftChecks(t *testing.T) {
	e := setup(t)
	exe, _ := os.Executable()
	repo, _ := gitServer(t, map[string]string{"main.tf": "# circuits\n"})
	var mu sync.Mutex
	got := map[string]run.Notification{}
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var n run.Notification
		json.NewDecoder(r.Body).Decode(&n)
		mu.Lock()
		got[n.Project] = n
		mu.Unlock()
		if strings.Contains(r.URL.Path, "fail") {
			w.WriteHeader(500)
		}
	}))
	defer hook.Close()
	var logged strings.Builder
	e.runner.Log = log.New(&syncWriter{w: &logged}, "", 0)
	ctx := context.Background()
	add := func(name, fake, schedule, hookPath string) int64 {
		id, err := e.st.CreateProject(ctx, store.Project{Name: name, GitURL: repo, GitRef: "main", Path: ".", Conn3xPath: exe, Env: "CONN3X_FAKE=" + fake,
			Schedule: schedule, WebhookURL: hook.URL + hookPath})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	drifted := add("drifted", "drift", "1h", "/T000/SECRET")
	steady := add("steady", "plan", "1h", "/T000/SECRET")
	broken := add("broken", "local", "0 * * * *", "/fail/SECRET")
	unscheduled := add("unscheduled", "drift", "", "/T000/SECRET")

	e.runner.Tick(ctx, time.Now().Add(2*time.Hour))
	e.runner.Wait()
	last := func(pid int64) store.Run {
		t.Helper()
		rn, err := e.st.LastRun(ctx, pid, store.KindDrift)
		if err != nil {
			t.Fatalf("project %d: %v", pid, err)
		}
		return rn
	}
	if rn := last(drifted); rn.Status != store.StatusSucceeded || rn.Outcome != store.OutcomeDrift || rn.CreatedBy.Valid {
		t.Errorf("drifted: %+v", rn)
	}
	if rn := last(steady); rn.Status != store.StatusSucceeded || rn.Outcome != store.OutcomeClean {
		t.Errorf("steady: %+v", rn)
	}
	if rn := last(broken); rn.Status != store.StatusFailed || rn.Outcome != "" {
		t.Errorf("broken: %+v", rn)
	}
	if _, err := e.st.LastRun(ctx, unscheduled, store.KindDrift); err == nil {
		t.Error("a project without a schedule was checked")
	}

	// Drift and a failed check are posted; a clean one isn't. A webhook
	// that fails is logged without its URL.
	driftRun := last(drifted).ID
	if n := got["drifted"]; n.RunID != driftRun || n.Outcome != "drift" || n.Status != "succeeded" || n.Link != fmt.Sprintf("/runs/%d", driftRun) ||
		fmt.Sprint(n.Hosts) != "[web1]" || n.Time.IsZero() || !strings.Contains(n.Text, "drifted on web1") {
		t.Errorf("drift notification %+v", n)
	}
	if n := got["broken"]; n.Status != "failed" || n.RunID != last(broken).ID {
		t.Errorf("failure notification %+v", n)
	}
	if _, ok := got["steady"]; ok || len(got) != 2 {
		t.Errorf("notifications %+v", got)
	}
	if l := logged.String(); !strings.Contains(l, "webhook answered 500") || strings.Contains(l, "SECRET") {
		t.Errorf("log:\n%s", l)
	}

	// Just checked, so nothing is due now.
	e.runner.Tick(ctx, time.Now())
	e.runner.Wait()
	if rn := last(drifted); rn.ID != driftRun {
		t.Errorf("checked again at once: %+v", rn)
	}

	e.login(t)
	_, body := e.get(fmt.Sprintf("/runs/%d", driftRun))
	for _, want := range []string{"<h1>Drift check", "started by the schedule", `<span class="status drift">drift</span>`, "Drift since the last apply", "<td>web1</td>"} {
		if !strings.Contains(body, want) {
			t.Errorf("drift run page lacks %q:\n%s", want, body)
		}
	}
	if _, body := e.get(fmt.Sprintf("/runs/%d", last(steady).ID)); !strings.Contains(body, "No drift.") {
		t.Errorf("clean run page:\n%s", body)
	}
	for query, want := range map[string]int64{"?status=drift": driftRun, "?status=clean": last(steady).ID, "?host=web1&status=drift": driftRun} {
		_, body := e.get("/runs" + query)
		if n := strings.Count(body, `<a href="/runs/`); n != 1 || !strings.Contains(body, fmt.Sprintf(`<a href="/runs/%d">`, want)) {
			t.Errorf("%s: %d runs:\n%s", query, n, body)
		}
	}
}

// syncWriter lets runs log from their goroutines while a test reads.
type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(b)
}

func TestDriftSettings(t *testing.T) {
	e := setup(t)
	e.login(t)
	project := e.createProject(t, "web", "https://example.com/r.git", ".", "conn3x", "")
	const hookURL = "https://hooks.example.com/services/T000/SECRET"
	save := func(extra url.Values) (*http.Response, string) {
		form := url.Values{"csrf": {e.csrf(project)}, "name": {"web"}, "git_url": {"https://example.com/r.git"}}
		for k, v := range extra {
			form[k] = v
		}
		resp, err := e.PostForm(e.base+project, form)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(body)
	}
	saved := func() store.Project {
		p, _ := e.st.Project(context.Background(), runID(t, project))
		return p
	}

	if resp, _ := save(url.Values{"schedule": {" 0  3 * * 1-5 "}, "webhook_url": {hookURL}}); resp.StatusCode != 303 {
		t.Fatalf("save: %d", resp.StatusCode)
	}
	if p := saved(); p.Schedule != "0 3 * * 1-5" || p.WebhookURL != hookURL {
		t.Errorf("%+v", p)
	}
	_, body := e.get(project)
	if !strings.Contains(body, `value="0 3 * * 1-5"`) || !strings.Contains(body, "One is set, to hooks.example.com") || strings.Contains(body, "SECRET") {
		t.Errorf("project page:\n%s", body)
	}

	// A blank field keeps the webhook; bad values are refused and the
	// page that says so doesn't show it either.
	if resp, _ := save(url.Values{"schedule": {"6h"}}); resp.StatusCode != 303 || saved().WebhookURL != hookURL || saved().Schedule != "6h" {
		t.Errorf("blank webhook: %d %+v", resp.StatusCode, saved())
	}
	for _, bad := range []url.Values{{"schedule": {"daily"}}, {"schedule": {"10s"}}, {"webhook_url": {"ftp://example.com/x"}}} {
		if resp, body := save(bad); resp.StatusCode != 400 || strings.Contains(body, "SECRET") {
			t.Errorf("%v: %d", bad, resp.StatusCode)
		}
	}
	if resp, _ := save(url.Values{"webhook_clear": {"1"}}); resp.StatusCode != 303 || saved().WebhookURL != "" || saved().Schedule != "" {
		t.Errorf("clear: %d %+v", resp.StatusCode, saved())
	}
	if resp := e.post(project, url.Values{"name": {"web"}, "git_url": {"https://example.com/r.git"}, "schedule": {"1h"}}); resp.StatusCode != 403 {
		t.Errorf("save without CSRF: %d", resp.StatusCode)
	}
}

// A drift check that finds drift, in a project that corrects or converges,
// plans, and applies that plan with no one approving it only when the plan
// passes the guards. Otherwise the plan waits, and the webhook says why.
func TestScheduledApply(t *testing.T) {
	e := setup(t)
	exe, _ := os.Executable()
	repo, _ := gitServer(t, map[string]string{"main.tf": "# circuits\n"})
	var mu sync.Mutex
	got := map[string][]run.Notification{}
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var n run.Notification
		json.NewDecoder(r.Body).Decode(&n)
		mu.Lock()
		got[n.Project] = append(got[n.Project], n)
		mu.Unlock()
	}))
	defer hook.Close()
	ctx := context.Background()
	add := func(name, fake, mode string, max int) int64 {
		id, err := e.st.CreateProject(ctx, store.Project{Name: name, GitURL: repo, GitRef: "main", Path: ".", Conn3xPath: exe, Env: "CONN3X_FAKE=" + fake,
			Schedule: "1h", WebhookURL: hook.URL, ScheduleMode: mode, MaxChanges: max})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	fix := add("fix", "driftfix", store.ModeCorrect, 0)
	wide := add("wide", "driftwide", store.ModeCorrect, 0)
	converge := add("converge", "driftwide", store.ModeConverge, 0)
	capped := add("capped", "driftwide", store.ModeConverge, 2)
	report := add("report", "driftfix", store.ModeReport, 0)

	e.runner.Tick(ctx, time.Now().Add(2*time.Hour))
	e.runner.Wait()

	applied := func(pid int64) (store.Run, bool) {
		t.Helper()
		rn, err := e.st.LastRun(ctx, pid, store.KindApply)
		if errors.Is(err, store.ErrNotFound) {
			return rn, false
		}
		if err != nil {
			t.Fatal(err)
		}
		return rn, true
	}
	planOf := func(pid int64) store.Run {
		t.Helper()
		rn, err := e.st.LastRun(ctx, pid, store.KindPlan)
		if err != nil {
			t.Fatalf("project %d has no plan: %v", pid, err)
		}
		return rn
	}
	for name, pid := range map[string]int64{"fix": fix, "converge": converge} {
		a, ok := applied(pid)
		if !ok || a.Status != store.StatusSucceeded || !a.BySchedule || a.ApprovedBy.Valid || a.PlanRunID.Int64 != planOf(pid).ID || !planOf(pid).BySchedule {
			t.Errorf("%s: apply %+v, %v", name, a, ok)
		}
		if ns := got[name]; len(ns) != 2 || ns[0].Outcome != "drift" || ns[1].Outcome != "corrected" || ns[1].RunID != a.ID {
			t.Errorf("%s: notifications %+v", name, ns)
		}
	}
	for name, c := range map[string]struct {
		pid  int64
		want string
	}{
		"wide":   {wide, "correcting drift only updates in place"},
		"capped": {capped, "makes 3 changes, more than the 2"},
	} {
		if a, ok := applied(c.pid); ok {
			t.Errorf("%s applied: %+v", name, a)
		}
		ns := got[name]
		if len(ns) != 2 || ns[1].Outcome != "waiting" || ns[1].RunID != planOf(c.pid).ID || !strings.Contains(ns[1].Text, c.want) {
			t.Errorf("%s: notifications %+v", name, ns)
		}
		// A person can still apply the plan that waits.
		if ok, err := e.st.Applicable(ctx, planOf(c.pid).ID); err != nil || !ok {
			t.Errorf("%s: plan not applicable: %v", name, err)
		}
	}
	if _, err := e.st.LastRun(ctx, report, store.KindPlan); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("report mode planned: %v", err)
	}

	e.login(t)
	a, _ := applied(fix)
	_, body := e.get(fmt.Sprintf("/runs/%d", a.ID))
	if !strings.Contains(body, "started by the schedule") || !strings.Contains(body, "approved by the schedule") {
		t.Errorf("apply page:\n%s", body)
	}
	_, body = e.get(fmt.Sprintf("/runs/%d", planOf(wide).ID))
	if !strings.Contains(body, "Waits for a person to approve") {
		t.Errorf("waiting plan page:\n%s", body)
	}
}

// Check drift now runs a check as the person who pressed it, and only
// looks: in a project that corrects drift, nothing is planned or applied.
// With -public-url, the webhook carries the run's full address.
func TestCheckDriftNow(t *testing.T) {
	e := setup(t)
	exe, _ := os.Executable()
	repo, _ := gitServer(t, map[string]string{"main.tf": "# circuits\n"})
	var mu sync.Mutex
	var got []run.Notification
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var n run.Notification
		json.NewDecoder(r.Body).Decode(&n)
		mu.Lock()
		got = append(got, n)
		mu.Unlock()
	}))
	defer hook.Close()
	e.runner.PublicURL = "https://conn3x.example.com/"
	ctx := context.Background()
	pid, err := e.st.CreateProject(ctx, store.Project{Name: "web", GitURL: repo, GitRef: "main", Path: ".", Conn3xPath: exe, Env: "CONN3X_FAKE=driftfix",
		WebhookURL: hook.URL, ScheduleMode: store.ModeCorrect})
	if err != nil {
		t.Fatal(err)
	}
	e.login(t)
	project := fmt.Sprintf("/projects/%d", pid)
	if _, page := e.get(project); !strings.Contains(page, "Check drift now") {
		t.Fatalf("no button:\n%s", page)
	}
	resp := e.post(project+"/drift", url.Values{"csrf": {e.csrf(project)}})
	if resp.StatusCode != 303 {
		t.Fatalf("check now: %d", resp.StatusCode)
	}
	e.runner.Wait()
	rn, err := e.st.LastRun(ctx, pid, store.KindDrift)
	if err != nil || rn.Outcome != store.OutcomeDrift || !rn.CreatedBy.Valid || rn.BySchedule || resp.Header.Get("Location") != fmt.Sprintf("/runs/%d", rn.ID) {
		t.Fatalf("drift run %+v, %v", rn, err)
	}
	if _, err := e.st.LastRun(ctx, pid, store.KindPlan); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a check somebody started planned: %v", err)
	}
	want := fmt.Sprintf("https://conn3x.example.com/runs/%d", rn.ID)
	if len(got) != 1 || got[0].URL != want || !strings.HasSuffix(got[0].Text, ": "+want) || got[0].Link != fmt.Sprintf("/runs/%d", rn.ID) {
		t.Errorf("notifications %+v", got)
	}
	if _, page := e.get(fmt.Sprintf("/runs/%d", rn.ID)); !strings.Contains(page, "started by admin") {
		t.Errorf("run page doesn't name who started it:\n%s", page)
	}
}

// fakeMailer keeps what it's asked to send.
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

// A project's drift email gets what its webhook would; a bad address is
// refused when the project is saved.
func TestDriftEmail(t *testing.T) {
	e := setup(t)
	exe, _ := os.Executable()
	repo, _ := gitServer(t, map[string]string{"main.tf": "# circuits\n"})
	m := &fakeMailer{}
	e.runner.Mailer = m
	e.runner.PublicURL = "https://conn3x.example.com"
	ctx := context.Background()
	pid, err := e.st.CreateProject(ctx, store.Project{Name: "web", GitURL: repo, GitRef: "main", Path: ".", Conn3xPath: exe, Env: "CONN3X_FAKE=drift",
		Schedule: "1h", NotifyEmail: "ops@example.com, oncall@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	e.runner.Tick(ctx, time.Now().Add(2*time.Hour))
	e.runner.Wait()
	rn, err := e.st.LastRun(ctx, pid, store.KindDrift)
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("ops@example.com,oncall@example.com|Conn3x: web drifted on web1 (run %d): https://conn3x.example.com/runs/%d|", rn.ID, rn.ID)
	if len(m.sent) != 1 || !strings.HasPrefix(m.sent[0], want) || !strings.Contains(m.sent[0], "Hosts: web1") {
		t.Errorf("sent %q", m.sent)
	}

	e.login(t)
	project := fmt.Sprintf("/projects/%d", pid)
	if _, page := e.get(project); !strings.Contains(page, `value="ops@example.com, oncall@example.com"`) {
		t.Errorf("form doesn't show the addresses:\n%s", page)
	}
	form := url.Values{"csrf": {e.csrf(project)}, "name": {"web"}, "git_url": {repo}, "conn3x_path": {exe}, "env": {"CONN3X_FAKE=drift"}, "notify_email": {"ops@example.com, nope"}}
	if resp, body := e.postBody(project, form); resp.StatusCode != 400 || !strings.Contains(body, "isn&#39;t an email address") {
		t.Errorf("bad address: %d\n%s", resp.StatusCode, body)
	}
}

// The fleet store keeps each run's step results and each host's latest
// facts, and its API answers by fact, host and outcome, only for projects
// the person can view.
func TestFleetStore(t *testing.T) {
	e := setup(t)
	exe, _ := os.Executable()
	repo, _ := gitServer(t, map[string]string{"main.tf": "# circuits\n"})
	e.login(t)
	project := e.createProject(t, "web", repo, ".", exe, "CONN3X_FAKE=plan\n")
	plan, _ := e.plan(t, project)
	e.apply(t, plan)
	e.runner.Wait()

	get := func(c *client, path string, v any) int {
		t.Helper()
		resp, body := c.get(path)
		if resp.StatusCode == 200 {
			if err := json.Unmarshal([]byte(body), v); err != nil {
				t.Fatalf("%s: %v\n%s", path, err, body)
			}
		}
		return resp.StatusCode
	}
	var hosts struct {
		Hosts []store.FleetHost `json:"hosts"`
	}
	if code := get(e.client, "/api/v1/hosts?fact=os_id:rocky&fact=packages:openssl", &hosts); code != 200 || len(hosts.Hosts) != 1 || hosts.Hosts[0].Host != "web1" || hosts.Hosts[0].Project != "web" {
		t.Fatalf("rocky with openssl: %d %+v", code, hosts)
	}
	f := hosts.Hosts[0].Facts
	if f["conn3x_host"]["os_version"] != "10.2" || f["conn3x_host"]["ssh"] != nil || f["conn3x_host"]["id"] != nil || f["conn3x_command"] != nil {
		t.Errorf("web1's facts %v", f)
	}
	if pk, _ := f["conn3x_packages"]["packages"].(map[string]any); pk["openssl"] != "3.2.2" || pk["hidden"] != nil {
		t.Errorf("packages kept %v", pk)
	}
	if get(e.client, "/api/v1/hosts?fact=os_id:debian", &hosts); len(hosts.Hosts) != 0 {
		t.Errorf("debian: %+v", hosts)
	}
	var res struct {
		Results []store.StepResult `json:"results"`
	}
	if get(e.client, "/api/v1/steps?outcome=failed", &res); len(res.Results) != 1 || res.Results[0].Host != "web1" || res.Results[0].Step != "box.deploy" || res.Results[0].Kind != store.ResultApplied {
		t.Errorf("failed steps %+v", res)
	}
	if get(e.client, "/api/v1/hosts/web2/changes?since=2000-01-01", &res); len(res.Results) != 1 || res.Results[0].Step != "box.build" || res.Results[0].Outcome != "ok" {
		t.Errorf("web2's changes %+v", res)
	}
	if get(e.client, "/api/v1/steps?circuit=other", &res); len(res.Results) != 0 {
		t.Errorf("another circuit %+v", res)
	}

	// Someone with no role on the project sees none of it; nobody signed in
	// gets a 401, not the sign-in page.
	bob := e.user(t, "bob", "", "")
	if get(bob, "/api/v1/hosts", &hosts); len(hosts.Hosts) != 0 {
		t.Errorf("bob sees %+v", hosts)
	}
	if get(bob, "/api/v1/steps", &res); len(res.Results) != 0 {
		t.Errorf("bob sees %+v", res)
	}
	if resp, body := newClient(t, e.base).get("/api/v1/hosts"); resp.StatusCode != 401 || !strings.Contains(body, "sign in") {
		t.Errorf("signed out: %d %s", resp.StatusCode, body)
	}

	// Results past the retention go; facts stay.
	if n, err := e.st.PruneStepResults(context.Background(), time.Now().Add(time.Hour).UTC().Format(time.RFC3339)); err != nil || n == 0 {
		t.Errorf("pruned %d, %v", n, err)
	}
	if get(e.client, "/api/v1/steps", &res); len(res.Results) != 0 {
		t.Errorf("after pruning %+v", res)
	}
	if get(e.client, "/api/v1/hosts", &hosts); len(hosts.Hosts) != 2 {
		t.Errorf("facts went with the results: %+v", hosts)
	}
}

// TestLoginSurvivesFavicon is the first sign-in in Chrome: the browser
// fetches /favicon.ico right after the sign-in page, signed out, and that
// must not void the token in the form already on screen.
func TestLoginSurvivesFavicon(t *testing.T) {
	e := setup(t)
	csrf := e.csrf("/login")
	for _, p := range []string{"/favicon.ico", "/robots.txt", "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png"} {
		if resp, _ := e.get(p); resp.StatusCode != http.StatusNotFound || resp.Header.Get("Set-Cookie") != "" {
			t.Errorf("GET %s signed out: %d, Set-Cookie %q; want 404 and no cookie", p, resp.StatusCode, resp.Header.Get("Set-Cookie"))
		}
	}
	// A second tab on /login keeps the token too.
	if again := e.csrf("/login"); again != csrf {
		t.Errorf("second GET /login changed the token")
	}
	if resp := e.post("/login", url.Values{"csrf": {csrf}, "name": {"admin"}, "password": {"pw"}}); resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("sign-in with the first page's token: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestLoginCSRFRefused(t *testing.T) {
	for name, form := range map[string]url.Values{
		"forged":  {"csrf": {strings.Repeat("ab", 32)}},
		"missing": {},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			e.csrf("/login")
			form.Set("name", "admin")
			form.Set("password", "pw")
			if resp := e.post("/login", form); resp.StatusCode != http.StatusForbidden {
				t.Errorf("%s token: %d, want 403", name, resp.StatusCode)
			}
		})
	}
	// No cookie and no token: two empty strings must not match.
	e := setup(t)
	if resp := e.post("/login", url.Values{"name": {"admin"}, "password": {"pw"}}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("no cookie, no token: %d, want 403", resp.StatusCode)
	}
	// A cookie that isn't a token the server made is replaced, not echoed.
	u, _ := url.Parse(e.base)
	e.Jar.SetCookies(u, []*http.Cookie{{Name: "csrf", Value: "x"}})
	if got := e.csrf("/login"); got == "x" || len(got) != 64 {
		t.Errorf("malformed cookie kept: %q", got)
	}
}

// An old link to a deleted project is a 404, not the next project made
// (conn3xorg/conn3x-ui#118).
// The new-project form shows main and . as placeholders, not values, so
// typing a branch doesn't append to them; left blank, the server still
// falls back to main and ., and the edit form shows the saved values.
func TestProjectFormPlaceholders(t *testing.T) {
	e := setup(t)
	exe, _ := os.Executable()
	e.login(t)
	_, body := e.get("/")
	for _, want := range []string{`<input id="git_ref" name="git_ref" value="" placeholder="main">`, `<input id="path" name="path" value="" placeholder=".">`} {
		if !strings.Contains(body, want) {
			t.Errorf("new-project form lacks %q", want)
		}
	}
	resp := e.post("/projects", url.Values{"csrf": {e.csrf("/")}, "name": {"blank"}, "git_url": {"https://example.com/r.git"}, "git_ref": {""}, "path": {""}, "conn3x_path": {exe}})
	if resp.StatusCode != 303 {
		t.Fatalf("create: %d", resp.StatusCode)
	}
	_, body = e.get(resp.Header.Get("Location"))
	for _, want := range []string{`<input id="git_ref" name="git_ref" value="main" placeholder="main">`, `<input id="path" name="path" value="." placeholder=".">`} {
		if !strings.Contains(body, want) {
			t.Errorf("blank project's edit form lacks %q", want)
		}
	}
	_, body = e.get(e.createProject(t, "saved", "https://example.com/r.git", "circuits", exe, ""))
	if want := `<input id="path" name="path" value="circuits" placeholder=".">`; !strings.Contains(body, want) {
		t.Errorf("edit form lacks %q", want)
	}
}

// A branch git couldn't have, or a path out of the repository, is refused
// on the form; one saved before the checks shows on the project's page,
// and a plan stops before it clones.
func TestProjectRefAndPathChecked(t *testing.T) {
	e := setup(t)
	exe, _ := os.Executable()
	e.login(t)
	form := func(csrfPath, ref, dir string) url.Values {
		return url.Values{"csrf": {e.csrf(csrfPath)}, "name": {"web"}, "git_url": {"https://example.com/r.git"}, "git_ref": {ref}, "path": {dir}, "conn3x_path": {exe}}
	}
	for _, c := range []struct{ ref, dir, want string }{
		{"a..b", "", "a branch or tag name git accepts"},
		{"feature/x.lock", "", "a branch or tag name git accepts"},
		{"", "../x", "must be inside the repository"},
		{"", "/etc", "must be inside the repository"},
	} {
		resp, body := e.postBody("/projects", form("/", c.ref, c.dir))
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, c.want) {
			t.Errorf("create with ref %q path %q: %d, want %q", c.ref, c.dir, resp.StatusCode, c.want)
		}
	}
	project := e.createProject(t, "web", "https://example.com/r.git", ".", exe, "")
	if resp, body := e.postBody(project, form(project, "a@{1}", ".")); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "a branch or tag name git accepts") {
		t.Errorf("edit with a bad ref: %d", resp.StatusCode)
	}

	id, err := e.st.CreateProject(context.Background(), store.Project{Name: "old", GitURL: "http://127.0.0.1:9/nothing.git", GitRef: "a..b", Path: ".", Conn3xPath: exe})
	if err != nil {
		t.Fatal(err)
	}
	old := fmt.Sprintf("/projects/%d", id)
	if resp, body := e.get(old); resp.StatusCode != http.StatusOK || !strings.Contains(body, `<p class="error">`) || !strings.Contains(body, "a branch or tag name git accepts") {
		t.Errorf("saved bad ref: %d\n%s", resp.StatusCode, body)
	}
	runPath, _ := e.plan(t, old)
	if _, body := e.get(runPath); !strings.Contains(body, `class="status failed"`) || !strings.Contains(body, "a branch or tag name git accepts") || strings.Contains(body, "git clone") {
		t.Errorf("plan of a saved bad ref:\n%s", body)
	}
}

func TestDeletedProjectLink(t *testing.T) {
	e := setup(t)
	exe, _ := os.Executable()
	e.login(t)
	e.createProject(t, "keep", "https://example.com/r.git", ".", exe, "")
	gone := e.createProject(t, "gone", "https://example.com/r.git", ".", exe, "")
	if resp := e.post(gone+"/delete", url.Values{"csrf": {e.csrf(gone)}}); resp.StatusCode != 303 {
		t.Fatalf("delete: %d", resp.StatusCode)
	}
	next := e.createProject(t, "next", "https://example.com/r.git", ".", exe, "")
	if next == gone {
		t.Fatalf("the new project took the deleted one's link, %s", gone)
	}
	if resp, body := e.get(gone); resp.StatusCode != http.StatusNotFound || strings.Contains(body, "next") {
		t.Errorf("old link: %d", resp.StatusCode)
	}
	if resp, _ := e.get(next); resp.StatusCode != http.StatusOK {
		t.Errorf("new project: %d", resp.StatusCode)
	}
}
