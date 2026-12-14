// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package web

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/conn3xorg/conn3x-ui/internal/store"
)

// api calls path with a bearer token and returns the status.
func api(t *testing.T, base, method, path, token string) int {
	t.Helper()
	req, _ := http.NewRequest(method, base+path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

var tokenRE = regexp.MustCompile(`c3ui_[A-Za-z0-9_-]{43}`)

// A token made on the account page reads the API as its user, shows once,
// can't write, and stops working when it's revoked or its user is
// disabled.
func TestAPITokens(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.login(t)
	csrf := e.csrf("/account")
	resp, err := e.PostForm(e.base+"/account/tokens", url.Values{"csrf": {csrf}, "name": {"inventory"}, "days": {"30"}})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("create: %v %v", resp, err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	tok := tokenRE.FindString(string(b))
	if tok == "" {
		t.Fatalf("no token shown:\n%s", b)
	}
	if _, page := e.get("/account"); strings.Contains(page, tok) {
		t.Error("the token shows again")
	}

	if code := api(t, e.base, "GET", "/api/v1/hosts", tok); code != http.StatusOK {
		t.Errorf("read with token: %d", code)
	}
	for name, c := range map[string]struct{ method, path, tok string }{
		"no token":    {"GET", "/api/v1/hosts", ""},
		"wrong token": {"GET", "/api/v1/hosts", "c3ui_" + strings.Repeat("A", 43)},
		"not a token": {"GET", "/api/v1/hosts", "something"},
		"a page":      {"GET", "/", tok},
	} {
		code := api(t, e.base, c.method, c.path, c.tok)
		if name == "a page" {
			if code != http.StatusSeeOther {
				t.Errorf("%s: %d, want a redirect to sign in", name, code)
			}
			continue
		}
		if code != http.StatusUnauthorized {
			t.Errorf("%s: %d, want 401", name, code)
		}
	}
	if code := api(t, e.base, "POST", "/api/v1/hosts", tok); code != http.StatusMethodNotAllowed {
		t.Errorf("write with token: %d, want 405", code)
	}

	for _, bad := range []url.Values{
		{"csrf": {csrf}, "name": {""}, "days": {"30"}},
		{"csrf": {csrf}, "name": {"x"}, "days": {"0"}},
		{"csrf": {csrf}, "name": {"x"}, "days": {"366"}},
		{"csrf": {csrf}, "name": {"inventory"}, "days": {"30"}},
	} {
		if resp := e.post("/account/tokens", bad); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%v: %d, want 400", bad, resp.StatusCode)
		}
	}

	toks, err := e.st.APITokens(ctx, 1)
	if err != nil || len(toks) != 1 || toks[0].LastUsedAt == "" {
		t.Fatalf("tokens %+v, %v", toks, err)
	}

	// A disabled user's token stops working, and works again when they're
	// enabled.
	uid, _ := e.st.CreateUser(ctx, "pat", "pw2")
	patTok, err := e.st.CreateAPIToken(ctx, uid, "x", 1, store.ScopeRead, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetUser(ctx, uid, false, true); err != nil {
		t.Fatal(err)
	}
	if code := api(t, e.base, "GET", "/api/v1/hosts", patTok); code != http.StatusUnauthorized {
		t.Errorf("disabled user's token: %d, want 401", code)
	}

	// A password reset, as after a taken-over account, revokes the user's
	// tokens along with their sessions.
	if err := e.st.SetUser(ctx, uid, false, false); err != nil {
		t.Fatal(err)
	}
	if code := api(t, e.base, "GET", "/api/v1/hosts", patTok); code != http.StatusOK {
		t.Fatalf("re-enabled user's token: %d", code)
	}
	if n, err := e.st.SetPassword(ctx, uid, "a brand new password 2", ""); err != nil || n != 1 {
		t.Fatalf("reset revoked %d, %v", n, err)
	}
	if code := api(t, e.base, "GET", "/api/v1/hosts", patTok); code != http.StatusUnauthorized {
		t.Errorf("token after a password reset: %d, want 401", code)
	}

	if resp := e.post("/account/tokens/"+strconv.FormatInt(toks[0].ID, 10)+"/delete", url.Values{"csrf": {csrf}}); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("revoke: %d", resp.StatusCode)
	}
	if code := api(t, e.base, "GET", "/api/v1/hosts", tok); code != http.StatusUnauthorized {
		t.Errorf("revoked token: %d, want 401", code)
	}
}

// apiPost posts body to path with a bearer token and returns the status
// and the decoded JSON reply.
func apiPost(t *testing.T, base, path, token, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest("POST", base+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	// A route the mux doesn't have answers in plain text.
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil && resp.StatusCode != http.StatusNotFound {
		t.Fatalf("%s: %d, not JSON: %v", path, resp.StatusCode, err)
	}
	return resp.StatusCode, out
}

// A run token starts a plan or a drift check as its maker, with their role
// on the project now, on its one project if it's bound to one, and goes
// in the audit log by name. A read token still can't.
func TestRunTokens(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	exe, _ := os.Executable()
	repo, _ := gitServer(t, map[string]string{"circuits/main.tf": "# circuits\n"})
	e.login(t)
	web := e.createProject(t, "web", repo, "circuits", exe, "CONN3X_FAKE=plan\n")
	db := e.createProject(t, "db", repo, "circuits", exe, "CONN3X_FAKE=plan\n")
	webID, _ := strconv.ParseInt(strings.TrimPrefix(web, "/projects/"), 10, 64)
	dbID, _ := strconv.ParseInt(strings.TrimPrefix(db, "/projects/"), 10, 64)
	p, _ := e.st.Project(ctx, webID)
	p.PlanVars = "app_version"
	if err := e.st.UpdateProject(ctx, p); err != nil {
		t.Fatal(err)
	}
	runs := func(pid int64) int {
		rs, err := e.st.Runs(ctx, pid)
		if err != nil {
			t.Fatal(err)
		}
		return len(rs)
	}

	pat := e.user(t, "pat", web, store.RolePlanner)
	patID := int64(2)
	if err := e.st.SetRole(ctx, dbID, patID, store.RoleViewer); err != nil {
		t.Fatal(err)
	}
	makeToken := func(form url.Values) (int, string) {
		form.Set("csrf", pat.csrf("/account"))
		form.Set("days", "30")
		resp, body := pat.postBody("/account/tokens", form)
		return resp.StatusCode, tokenRE.FindString(body)
	}
	_, readTok := makeToken(url.Values{"name": {"inventory"}})
	_, runTok := makeToken(url.Values{"name": {"ci"}, "scope": {"run"}})
	_, boundTok := makeToken(url.Values{"name": {"web-ci"}, "scope": {"run"}, "project": {strconv.FormatInt(webID, 10)}})
	if readTok == "" || runTok == "" || boundTok == "" {
		t.Fatal("a token wasn't made")
	}
	for name, form := range map[string]url.Values{
		"bad scope":                 {"name": {"a"}, "scope": {"admin"}},
		"read token on a project":   {"name": {"b"}, "project": {strconv.FormatInt(webID, 10)}},
		"bound where only a viewer": {"name": {"c"}, "scope": {"run"}, "project": {strconv.FormatInt(dbID, 10)}},
		"bound to no project":       {"name": {"d"}, "scope": {"run"}, "project": {"999"}},
	} {
		if code, _ := makeToken(form); code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, code)
		}
	}
	if _, page := pat.get("/account"); !strings.Contains(page, "<td>read</td>") || !strings.Contains(page, "<td>run</td>") || !strings.Contains(page, "<td>run on web</td>") {
		t.Errorf("the account page doesn't show scopes:\n%s", page)
	}

	// A read token still can't write, and nothing starts.
	if code, _ := apiPost(t, e.base, "/api/v1"+web+"/plan", readTok, ""); code != http.StatusMethodNotAllowed {
		t.Errorf("plan with a read token: %d, want 405", code)
	}
	if code := api(t, e.base, "GET", "/api/v1/hosts", runTok); code != http.StatusOK {
		t.Errorf("a run token reads: %d", code)
	}

	// A run token starts a plan, with a variable on the project's list.
	code, out := apiPost(t, e.base, "/api/v1"+web+"/plan", runTok, `{"variables": {"app_version": "1.4.2"}}`)
	runID, _ := out["run_id"].(float64)
	if code != http.StatusCreated || runID == 0 || out["url"] != "/runs/"+strconv.Itoa(int(runID)) {
		t.Fatalf("plan with a run token: %d %v", code, out)
	}
	rn, _ := e.st.Run(ctx, int64(runID))
	in, _ := e.st.RunEventInput(ctx, int64(runID))
	if rn.Kind != store.KindPlan || rn.CreatedBy.Int64 != patID || rn.Limit != "" || strings.Join(in.Env, ",") != "TF_VAR_app_version=1.4.2" {
		t.Errorf("run %+v, env %q", rn, in.Env)
	}

	// A run token can also pass a valid host limit when starting a plan.
	code, out = apiPost(t, e.base, "/api/v1"+web+"/plan", runTok, `{"variables": {"app_version": "1.4.2"}, "limit": " web* "}`)
	limitedRunID, _ := out["run_id"].(float64)
	if code != http.StatusCreated || limitedRunID == 0 {
		t.Fatalf("limited plan with a run token: %d %v", code, out)
	}
	limRn, _ := e.st.Run(ctx, int64(limitedRunID))
	limIn, _ := e.st.RunEventInput(ctx, int64(limitedRunID))
	if limRn.Kind != store.KindPlan || limRn.Limit != "web*" || limIn.Limit != "web*" {
		t.Errorf("limited run = %+v, input = %+v", limRn, limIn)
	}

	// A whitespace-only limit starts an unlimited plan.
	code, out = apiPost(t, e.base, "/api/v1"+web+"/plan", runTok, `{"limit": "   "}`)
	blankLimID, _ := out["run_id"].(float64)
	if blankRn, _ := e.st.Run(ctx, int64(blankLimID)); code != http.StatusCreated || blankLimID == 0 || blankRn.Limit != "" {
		t.Fatalf("blank-limit plan = %d %v %+v", code, out, blankRn)
	}

	// Existing token restrictions stay intact even when a limit is supplied.
	for _, body := range []string{`{"limit": "web1"}`, `{"limit": "web["}`} {
		if code, _ := apiPost(t, e.base, "/api/v1"+web+"/plan", readTok, body); code != http.StatusMethodNotAllowed {
			t.Errorf("limited plan with a read token (%s): %d, want 405", body, code)
		}
	}

	// Nothing is started by a request it refuses.
	before := runs(webID) + runs(dbID)
	for name, c := range map[string]struct {
		path, tok, body string
		want            int
	}{
		"a variable not on the list":  {"/api/v1" + web + "/plan", runTok, `{"variables": {"TF_CLI_ARGS": "-x"}}`, 400},
		"a control character":         {"/api/v1" + web + "/plan", runTok, `{"variables": {"app_version": "1\n2"}}`, 400},
		"invalid limit glob":          {"/api/v1" + web + "/plan", runTok, `{"limit": "web["}`, 400},
		"limit starting with dash":    {"/api/v1" + web + "/plan", runTok, `{"limit": "-input=false"}`, 400},
		"limit with control char":     {"/api/v1" + web + "/plan", runTok, `{"limit": "web1\nweb2"}`, 400},
		"non-string limit":            {"/api/v1" + web + "/plan", runTok, `{"limit": 123}`, 400},
		"an unknown field":            {"/api/v1" + web + "/plan", runTok, `{"vars": {}}`, 400},
		"not JSON":                    {"/api/v1" + web + "/plan", runTok, `app_version=1`, 400},
		"only a viewer there":         {"/api/v1" + db + "/plan", runTok, ``, 403},
		"viewer with invalid limit":   {"/api/v1" + db + "/plan", runTok, `{"limit": "web["}`, 403},
		"drift as only a viewer":      {"/api/v1" + db + "/drift", runTok, ``, 403},
		"bound to another project":    {"/api/v1" + db + "/drift", boundTok, ``, 403},
		"bound project with limit":    {"/api/v1" + db + "/plan", boundTok, `{"limit": "web1"}`, 403},
		"bound project invalid limit": {"/api/v1" + db + "/plan", boundTok, `{"limit": "web["}`, 403},
		"no such project":             {"/api/v1/projects/999/plan", runTok, ``, 404},
		"apply":                       {"/api/v1/runs/" + strconv.Itoa(int(runID)) + "/apply", runTok, ``, 404},
		"apply cannot override limit": {"/api/v1/runs/" + strconv.Itoa(int(limitedRunID)) + "/apply", runTok, `{"limit": "all"}`, 404},
	} {
		if code, out := apiPost(t, e.base, c.path, c.tok, c.body); code != c.want {
			t.Errorf("%s: %d %v, want %d", name, code, out, c.want)
		}
	}
	// Made a planner on db, the bound token is still refused there.
	if err := e.st.SetRole(ctx, dbID, patID, store.RolePlanner); err != nil {
		t.Fatal(err)
	}
	if code, _ := apiPost(t, e.base, "/api/v1"+db+"/plan", boundTok, ""); code != http.StatusForbidden {
		t.Errorf("bound token on another project: %d, want 403", code)
	}
	if n := runs(webID) + runs(dbID); n != before {
		t.Errorf("%d runs started by refused requests", n-before)
	}

	// The bound token starts a drift check on its own project; drift checks take no limit.
	code, out = apiPost(t, e.base, "/api/v1"+web+"/drift", boundTok, `{"limit": "web1"}`)
	driftID, _ := out["run_id"].(float64)
	if rn, _ := e.st.Run(ctx, int64(driftID)); code != http.StatusCreated || rn.Kind != store.KindDrift || rn.Limit != "" {
		t.Errorf("drift with a bound token: %d %v %+v", code, out, rn)
	}

	// Demoted after the tokens were made, pat's tokens can't start runs.
	if err := e.st.SetRole(ctx, webID, patID, store.RoleViewer); err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{runTok, boundTok} {
		if code, _ := apiPost(t, e.base, "/api/v1"+web+"/plan", tok, ""); code != http.StatusForbidden {
			t.Errorf("token of a demoted planner: %d, want 403", code)
		}
	}
	// Removed from the project, likewise, including before limit validation.
	if err := e.st.SetRole(ctx, webID, patID, ""); err != nil {
		t.Fatal(err)
	}
	if code, _ := apiPost(t, e.base, "/api/v1"+web+"/drift", runTok, ""); code != http.StatusForbidden {
		t.Errorf("token of a removed user: %d, want 403", code)
	}
	if code, _ := apiPost(t, e.base, "/api/v1"+web+"/plan", runTok, `{"limit": "web["}`); code != http.StatusForbidden {
		t.Errorf("removed user plan with invalid limit: %d, want 403", code)
	}

	// A session cookie without a token still needs the CSRF token, even
	// on the API's routes.
	resp, err := e.Post(e.base+"/api/v1"+web+"/plan", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("session POST without CSRF: %d, want 403", resp.StatusCode)
	}

	log, _ := e.st.AuditLog(ctx, store.AuditFilter{}, 100, 0)
	var got []string
	for _, l := range log {
		got = append(got, l.UserName+" "+l.ProjectName+" "+l.Action+": "+l.Detail)
	}
	joined := strings.Join(got, "\n")
	for _, want := range []string{
		"pat  api token create: inventory, 30 days, read",
		"pat  api token create: ci, 30 days, run",
		"pat web api token create: web-ci, 30 days, run on web",
		`pat web plan: run ` + strconv.Itoa(int(runID)) + ` with ["TF_VAR_app_version=1.4.2"], by API token "ci"`,
		`pat web plan: run ` + strconv.Itoa(int(limitedRunID)) + ` with ["TF_VAR_app_version=1.4.2"], limited to "web*", by API token "ci"`,
		`pat web drift check: run ` + strconv.Itoa(int(driftID)) + `, by API token "web-ci"`,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("audit lacks %q:\n%s", want, joined)
		}
	}
}

func TestAPIRunStatus(t *testing.T) {
	e := setup(t)
	e.login(t)
	ctx := context.Background()
	path := e.createProject(t, "polling", "https://example.invalid/repo", "", "", "")
	projectID, err := strconv.ParseInt(strings.TrimPrefix(path, "/projects/"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	e.user(t, "reader", path, store.RoleViewer)

	makeToken := func(userID int64, scope string) string {
		t.Helper()
		tok, err := e.st.CreateAPIToken(ctx, userID, "poll", 1, scope, 0)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	runID, err := e.st.CreateRun(ctx, projectID, store.KindPlan, 1)
	check(err)
	runPath := "/runs/" + strconv.FormatInt(runID, 10)
	readTok, runTok := makeToken(2, store.ScopeRead), makeToken(1, store.ScopeRun)
	get := func(path, token string) (int, map[string]any) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, e.base+"/api/v1"+path, nil)
		check(err)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		check(err)
		defer resp.Body.Close()
		var out map[string]any
		check(json.NewDecoder(resp.Body).Decode(&out))
		return resp.StatusCode, out
	}
	readState := func(token, status string) map[string]any {
		t.Helper()
		code, out := get(runPath, token)
		if code != http.StatusOK || out["status"] != status || out["url"] != runPath {
			t.Fatalf("status response %d %+v, want %s %s", code, out, status, runPath)
		}
		return out
	}

	out := readState(runTok, store.StatusQueued)
	if _, found := out["changes"]; found || out["started_at"] != nil || out["finished_at"] != nil {
		t.Fatalf("queued run has a result or timestamps: %+v", out)
	}
	if _, found := out["limit"]; found {
		t.Fatalf("unlimited run unexpectedly includes limit: %+v", out)
	}
	_, err = e.st.StartRun(ctx, runID)
	check(err)
	_, err = e.st.AppendEvent(ctx, runID, []byte(`{"type":"change_summary","changes":{"add":2,"change":1,"remove":3,"operation":"plan"}}`))
	check(err)
	out = readState(readTok, store.StatusRunning)
	if _, found := out["changes"]; found || out["started_at"] == nil || out["finished_at"] != nil {
		t.Fatalf("running run has an unexpected result or timestamps: %+v", out)
	}

	_, err = e.st.FinishRun(ctx, runID, store.StatusSucceeded, "")
	check(err)
	for _, tok := range []string{runTok, readTok} {
		out = readState(tok, store.StatusSucceeded)
		change, _ := out["changes"].(map[string]any)
		if change["add"] != float64(2) || change["change"] != float64(1) || change["destroy"] != float64(3) || change["import"] != float64(0) || out["finished_at"] == nil {
			t.Fatalf("completed run has unexpected result: %+v", out)
		}
	}

	_, err = e.st.AppendEvent(ctx, runID, []byte(`{"type":"change_summary","changes":{"add":0,"change":0,"remove":0,"operation":"plan"}}`))
	check(err)
	out = readState(readTok, store.StatusSucceeded)
	change, _ := out["changes"].(map[string]any)
	for _, key := range []string{"add", "change", "destroy", "import"} {
		if change[key] != float64(0) {
			t.Fatalf("explicit empty summary not reported: %+v", out)
		}
	}

	// Limited plans and their applies expose limit in the run status JSON.
	limPlanID, err := e.st.CreatePlanRun(ctx, projectID, 1, nil, "web*")
	check(err)
	code, limOut := get("/runs/"+strconv.FormatInt(limPlanID, 10), readTok)
	if code != http.StatusOK || limOut["limit"] != "web*" {
		t.Fatalf("limited plan status = %d %+v, want limit=web*", code, limOut)
	}
	_, err = e.st.FinishRun(ctx, limPlanID, store.StatusSucceeded, "")
	check(err)
	limApplyID, err := e.st.CreateApply(ctx, limPlanID, 1)
	check(err)
	code, applyOut := get("/runs/"+strconv.FormatInt(limApplyID, 10), readTok)
	if code != http.StatusOK || applyOut["limit"] != "web*" {
		t.Fatalf("limited apply status = %d %+v, want inherited limit=web*", code, applyOut)
	}

	check(e.st.SetRole(ctx, projectID, 2, ""))
	code, hidden := get(runPath, readTok)
	missingCode, missing := get("/runs/99999", readTok)
	if code != http.StatusNotFound || missingCode != http.StatusNotFound || hidden["error"] != "no such run" || missing["error"] != hidden["error"] {
		t.Fatalf("hidden (%d, %+v) and missing (%d, %+v) did not match", code, hidden, missingCode, missing)
	}
}
