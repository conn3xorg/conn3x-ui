// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package web

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/conn3xorg/conn3x-ui/internal/store"
)

// planWith starts a plan with form's fields beside the CSRF token and reads
// its stream to the done event.
func (c *client) planWith(t *testing.T, project string, form url.Values) (runPath string, events []string) {
	t.Helper()
	form.Set("csrf", c.csrf(project))
	resp := c.post(project+"/plan", form)
	runPath = resp.Header.Get("Location")
	if resp.StatusCode != 303 || !strings.HasPrefix(runPath, "/runs/") {
		t.Fatalf("plan: %d %s", resp.StatusCode, runPath)
	}
	es, err := c.Get(c.base + runPath + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer es.Body.Close()
	events, done := readEvents(bufio.NewScanner(es.Body), nil)
	if !done {
		t.Fatal("stream ended without done")
	}
	return runPath, events
}

// A site admin lists the variables a plan may take; a planner fills them
// in, and the values reach the run as TF_VAR_ and show on the run page and
// in the audit log.
func TestPlanVariables(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	exe, _ := os.Executable()
	repo, _ := gitServer(t, map[string]string{"circuits/main.tf": "# circuits\n"})
	e.login(t)
	project := e.createProject(t, "web", repo, "circuits", exe, "CONN3X_FAKE=plan\n")
	pid, _ := strconv.ParseInt(strings.TrimPrefix(project, "/projects/"), 10, 64)
	edit := func(c *client, vars string) *http.Response {
		return c.post(project, url.Values{"csrf": {c.csrf(project)}, "name": {"web"}, "git_url": {repo}, "path": {"circuits"}, "conn3x_path": {exe}, "env": {"CONN3X_FAKE=plan"}, "plan_vars": {vars}})
	}
	if resp := edit(e.client, "app_version\n1bad"); resp.StatusCode != 400 {
		t.Errorf("a name that isn't an identifier: %d", resp.StatusCode)
	}
	if resp := edit(e.client, "app_version\r\nmaintenance\napp_version"); resp.StatusCode != 303 {
		t.Fatalf("set plan_vars: %d", resp.StatusCode)
	}
	if p, _ := e.st.Project(ctx, pid); p.PlanVars != "app_version\nmaintenance" {
		t.Errorf("plan_vars %q", p.PlanVars)
	}

	planner := func(name, role string) *client {
		uid, _ := e.st.CreateUser(ctx, name, "pw-"+name)
		if err := e.st.SetRole(ctx, pid, uid, role); err != nil {
			t.Fatal(err)
		}
		c := newClient(t, e.base)
		c.loginAs(t, name, "pw-"+name)
		return c
	}
	pat := planner("pat", store.RolePlanner)
	if _, page := pat.get(project); !strings.Contains(page, `name="var_app_version"`) || !strings.Contains(page, `name="var_maintenance"`) || !strings.Contains(page, "put secrets in Credentials") {
		t.Errorf("plan form:\n%s", page)
	}

	runPath, events := pat.planWith(t, project, url.Values{"var_app_version": {"1.4.2"}, "var_maintenance": {""}})
	if joined := strings.Join(events, "\n"); !strings.Contains(joined, "var app_version=1.4.2") {
		t.Errorf("the run didn't get TF_VAR_app_version:\n%s", joined)
	}
	if _, page := pat.get(runPath); !strings.Contains(page, "<code>TF_VAR_app_version=1.4.2</code>") || strings.Contains(page, "TF_VAR_maintenance") {
		t.Errorf("run page:\n%s", page)
	}
	if _, page := e.get("/audit"); !strings.Contains(page, "TF_VAR_app_version=1.4.2") {
		t.Errorf("audit page lacks the value:\n%s", page)
	}

	// Blank is not given: the configuration's default applies.
	runPath, events = pat.planWith(t, project, url.Values{"var_app_version": {""}})
	if joined := strings.Join(events, "\n"); strings.Contains(joined, "var app_version") {
		t.Errorf("a blank value reached the run:\n%s", joined)
	}
	if _, page := pat.get(runPath); strings.Contains(page, "Variables:") {
		t.Errorf("run page shows variables for a blank value:\n%s", page)
	}

	// Refused, and nothing started.
	next, _ := strconv.ParseInt(strings.TrimPrefix(runPath, "/runs/"), 10, 64)
	next++
	for what, form := range map[string]url.Values{
		"a name not on the list": {"var_allowed_cidrs": {"0.0.0.0/0"}},
		"PATH":                   {"var_PATH": {"/tmp"}},
		"a newline":              {"var_app_version": {"1.4.2\nTF_VAR_allowed_cidrs=0.0.0.0/0"}},
		"a carriage return":      {"var_app_version": {"1.4.2\r"}},
		"a NUL":                  {"var_app_version": {"1.4.2\x00"}},
		"a value too long":       {"var_app_version": {strings.Repeat("9", 4097)}},
		"a name sent twice":      {"var_app_version": {"1", "2"}},
	} {
		form.Set("csrf", pat.csrf(project))
		if resp := pat.post(project+"/plan", form); resp.StatusCode != 400 {
			t.Errorf("%s: %d, want 400", what, resp.StatusCode)
		}
	}
	if resp := pat.post(project+"/plan", url.Values{"var_app_version": {"1.4.2"}}); resp.StatusCode != 403 {
		t.Errorf("plan without CSRF: %d", resp.StatusCode)
	}
	if _, err := e.st.Run(ctx, next); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a refused plan started run %d: %v", next, err)
	}

	// Only a site admin changes the list.
	if resp := edit(pat, "app_version\nallowed_cidrs"); resp.StatusCode != 403 {
		t.Errorf("planner edits plan_vars: %d, want 403", resp.StatusCode)
	}
	if resp := edit(planner("ada", store.RoleAdmin), "app_version\nallowed_cidrs"); resp.StatusCode != 400 {
		t.Errorf("project admin edits plan_vars: %d, want 400", resp.StatusCode)
	}
	if p, _ := e.st.Project(ctx, pid); p.PlanVars != "app_version\nmaintenance" {
		t.Errorf("plan_vars changed to %q", p.PlanVars)
	}
	log, _ := e.st.AuditLog(ctx, store.AuditFilter{}, 50, 0)
	var details []string
	for _, a := range log {
		details = append(details, a.Action+": "+a.Detail)
	}
	joined := strings.Join(details, "\n")
	if !strings.Contains(joined, `plan variables change: [] to ["app_version" "maintenance"]`) || !strings.Contains(joined, `with ["TF_VAR_app_version=1.4.2"]`) {
		t.Errorf("audit:\n%s", joined)
	}
}

// TestRealConn3xPlanVariables plans, with the conn3x binary CONN3X_BIN
// names, a configuration whose variable has a validation block: a bad
// value fails the plan with the configuration's own message.
func TestRealConn3xPlanVariables(t *testing.T) {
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
	repo, _ := gitServer(t, map[string]string{"main.tf": fmt.Sprintf(`terraform {
  backend "http" {
    address = %q
  }
}
variable "app_version" {
  type    = string
  default = "1.0.0"
  validation {
    condition     = can(regex("^[0-9]+[.][0-9]+[.][0-9]+$", var.app_version))
    error_message = "app_version must look like 1.2.3."
  }
}
resource "terraform_data" "app" { input = var.app_version }
`, stateSrv.URL+"/state")})
	e := setup(t)
	e.login(t)
	project := e.createProject(t, "app", repo, ".", bin, "")
	resp := e.post(project, url.Values{"csrf": {e.csrf(project)}, "name": {"app"}, "git_url": {repo}, "conn3x_path": {bin}, "plan_vars": {"app_version"}})
	if resp.StatusCode != 303 {
		t.Fatalf("set plan_vars: %d", resp.StatusCode)
	}

	runPath, events := e.planWith(t, project, url.Values{"var_app_version": {"latest"}})
	rn, _ := e.st.Run(context.Background(), 1)
	_, page := e.get(runPath)
	if rn.Status != store.StatusFailed || !strings.Contains(page, "app_version must look like 1.2.3.") {
		t.Errorf("bad value: run %+v:\n%s\n%s", rn, strings.Join(events, "\n"), page)
	}
	runPath, events = e.planWith(t, project, url.Values{"var_app_version": {"1.4.2"}})
	rn, _ = e.st.Run(context.Background(), 2)
	if _, page := e.get(runPath); rn.Status != store.StatusSucceeded || !strings.Contains(page, "1 to add") {
		t.Errorf("good value: run %+v:\n%s\n%s", rn, strings.Join(events, "\n"), page)
	}
}
