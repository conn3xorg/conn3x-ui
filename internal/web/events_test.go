package web

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/conn3xorg/conn3x-ui/internal/store"
)

// hookPost sends body to a rule's hook with the given headers and returns
// the status and the JSON answer.
func hookPost(t *testing.T, base string, ruleID int64, body string, h map[string]string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest("POST", fmt.Sprintf("%s/hooks/%d", base, ruleID), strings.NewReader(body))
	for k, v := range h {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func signed(secret []byte, body, delivery string, at time.Time) map[string]string {
	ts := strconv.FormatInt(at.Unix(), 10)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(ts + "." + delivery + "." + body))
	return map[string]string{"X-Conn3x-Timestamp": ts, "X-Conn3x-Delivery": delivery, "X-Conn3x-Signature": "sha256=" + hex.EncodeToString(mac.Sum(nil))}
}

// An event rule starts a drift check for a signed request or a matching
// alert, once per debounce, and refuses anything unsigned, stale, replayed
// or for another rule. The run says which rule started it and keeps the
// event.
func TestEventRules(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if err := e.st.SetKey(bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	exe, _ := os.Executable()
	repo, _ := gitServer(t, map[string]string{"main.tf": "# circuits\n"})
	pid, err := e.st.CreateProject(ctx, store.Project{Name: "web", GitURL: repo, GitRef: "main", Path: ".", Conn3xPath: exe, Env: "CONN3X_FAKE=drift"})
	if err != nil {
		t.Fatal(err)
	}
	anyRule, secret, err := e.st.CreateEventRule(ctx, store.EventRule{ProjectID: pid, Name: "any", Mode: store.ModeReport, DebounceMinutes: 10})
	if err != nil {
		t.Fatal(err)
	}
	disk, diskSecret, err := e.st.CreateEventRule(ctx, store.EventRule{ProjectID: pid, Name: "disk", Alertname: "DiskFull", Labels: "severity=critical", Mode: store.ModeReport, DebounceMinutes: 10})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	e.login(t)

	for name, h := range map[string]map[string]string{
		"unsigned":        nil,
		"wrong secret":    signed([]byte("nope"), "{}", "d0", now),
		"stale":           signed(secret, "{}", "d0", now.Add(-10*time.Minute)),
		"no delivery ID":  func() map[string]string { h := signed(secret, "{}", "", now); delete(h, "X-Conn3x-Delivery"); return h }(),
		"wrong bearer":    {"Authorization": "Bearer " + hex.EncodeToString(diskSecret)},
		"other rule's ID": signed(diskSecret, "{}", "d0", now),
	} {
		if code, _ := hookPost(t, e.base, anyRule.ID, "{}", h); code != http.StatusUnauthorized {
			t.Errorf("%s: %d, want 401", name, code)
		}
	}
	if code, _ := hookPost(t, e.base, 9999, "{}", signed(secret, "{}", "d0", now)); code != http.StatusUnauthorized {
		t.Errorf("unknown rule: %d, want 401", code)
	}

	code, out := hookPost(t, e.base, anyRule.ID, "{}", signed(secret, "{}", "d1", now))
	if code != http.StatusAccepted || out["result"] != "started" {
		t.Fatalf("signed: %d %v", code, out)
	}
	if code, _ := hookPost(t, e.base, anyRule.ID, "{}", signed(secret, "{}", "d1", now)); code != http.StatusConflict {
		t.Errorf("replay: %d, want 409", code)
	}
	// A captured request sent again under a new delivery ID no longer
	// matches its signature.
	replay := signed(secret, "{}", "d1", now)
	replay["X-Conn3x-Delivery"] = "d1-again"
	if code, _ := hookPost(t, e.base, anyRule.ID, "{}", replay); code != http.StatusUnauthorized {
		t.Errorf("replay under a new delivery ID: %d, want 401", code)
	}
	// Moving text from the body into the ID across a dot keeps the joined
	// string the same, so an ID with a dot is refused.
	body := `{"v":"1.2"}`
	shifted := signed(secret, body, "d5", now)
	shifted["X-Conn3x-Delivery"] = `d5.{"v":"1`
	if code, _ := hookPost(t, e.base, anyRule.ID, `2"}`, shifted); code != http.StatusUnauthorized {
		t.Errorf("text moved from the body into the ID: %d, want 401", code)
	}
	if code, _ := hookPost(t, e.base, anyRule.ID, "{}", signed(secret, "{}", "d.6", now)); code != http.StatusUnauthorized {
		t.Errorf("a delivery ID with a dot: %d, want 401", code)
	}
	if code, out := hookPost(t, e.base, anyRule.ID, "{}", signed(secret, "{}", "d2", now)); code != http.StatusAccepted || out["result"] != "folded" {
		t.Errorf("inside the debounce: %d %v", code, out)
	}
	e.runner.Wait()
	runID := int64(out["run"].(float64))
	rn, err := e.st.Run(ctx, runID)
	if err != nil || rn.Kind != store.KindDrift || rn.EventRule != "any" || rn.Status != store.StatusSucceeded || rn.CreatedBy.Valid {
		t.Fatalf("run %+v, %v", rn, err)
	}
	if _, page := e.get(fmt.Sprintf("/runs/%d", runID)); !strings.Contains(page, "started by event rule any") || !strings.Contains(page, "The event that started it") {
		t.Errorf("run page doesn't say what started it:\n%s", page)
	}

	bearer := map[string]string{"Authorization": "Bearer " + hex.EncodeToString(diskSecret)}
	alert := func(status, name, severity string) string {
		return fmt.Sprintf(`{"alerts":[{"status":%q,"labels":{"alertname":%q,"severity":%q,"instance":"web1"}}]}`, status, name, severity)
	}
	for _, body := range []string{alert("firing", "DiskFull", "warning"), alert("resolved", "DiskFull", "critical"), alert("firing", "CPU", "critical"), "not json"} {
		if code, out := hookPost(t, e.base, disk.ID, body, bearer); code != http.StatusAccepted || out["result"] != "no match" {
			t.Errorf("%s: %d %v, want no match", body, code, out)
		}
	}
	if code, out := hookPost(t, e.base, disk.ID, alert("firing", "DiskFull", "critical"), bearer); code != http.StatusAccepted || out["result"] != "started" {
		t.Errorf("matching alert: %d %v", code, out)
	}
	e.runner.Wait()

	if code, _ := hookPost(t, e.base, anyRule.ID, strings.Repeat("x", hookMaxBody+1), signed(secret, "", "d3", now)); code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized: %d, want 413", code)
	}
}

// Only a site admin adds or deletes a rule, the secret shows once, and both
// go in the audit log.
func TestEventRuleForm(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if err := e.st.SetKey(bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	e.login(t)
	exe, _ := os.Executable()
	path := e.createProject(t, "web", "https://example.com/r.git", ".", exe, "")
	csrf := e.csrf(path)
	form := url.Values{"csrf": {csrf}, "name": {"disk-full"}, "alertname": {"DiskFull"}, "labels": {"severity=critical"}, "mode": {"correct"}, "debounce": {"15"}}

	resp, err := e.PostForm(e.base+path+"/events", form)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("create: %v %v", resp, err)
	}
	var page bytes.Buffer
	page.ReadFrom(resp.Body)
	resp.Body.Close()
	if !strings.Contains(page.String(), "won't be shown again") {
		t.Fatalf("no secret shown:\n%s", page.String())
	}
	if _, again := e.get(path); strings.Contains(again, "won't be shown again") {
		t.Error("the secret shows again")
	}
	for _, bad := range []url.Values{
		{"name": {"has space"}, "mode": {"report"}, "debounce": {"10"}},
		{"name": {"x"}, "labels": {"not a pair"}, "mode": {"report"}, "debounce": {"10"}},
		{"name": {"x"}, "mode": {"apply-everything"}, "debounce": {"10"}},
		{"name": {"x"}, "mode": {"report"}, "debounce": {"0"}},
		{"name": {"disk-full"}, "mode": {"report"}, "debounce": {"10"}},
		{"name": {"y"}, "limit_label": {"instance"}, "mode": {"report"}, "debounce": {"10"}},
		{"name": {"y"}, "alertname": {"A"}, "limit_label": {"not-a-label"}, "mode": {"report"}, "debounce": {"10"}},
		{"name": {"y"}, "alertname": {"A"}, "vars": {"mount"}, "mode": {"report"}, "debounce": {"10"}},
	} {
		bad.Set("csrf", csrf)
		if resp := e.post(path+"/events", bad); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%v: %d, want 400", bad, resp.StatusCode)
		}
	}

	pid, _ := strconv.ParseInt(strings.TrimPrefix(path, "/projects/"), 10, 64)
	rules, err := e.st.EventRules(ctx, pid)
	if err != nil || len(rules) != 1 || rules[0].Mode != store.ModeCorrect || rules[0].DebounceMinutes != 15 {
		t.Fatalf("rules %+v, %v", rules, err)
	}

	// A project admin who isn't a site admin can't add one.
	uid, _ := e.st.CreateUser(ctx, "pat", "pw2")
	if err := e.st.SetRole(ctx, pid, uid, store.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	pat := newClient(t, e.base)
	pat.loginAs(t, "pat", "pw2")
	patCSRF := pat.csrf(path)
	if resp := pat.post(path+"/events", url.Values{"csrf": {patCSRF}, "name": {"mine"}, "mode": {"converge"}, "debounce": {"1"}}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("project admin: %d, want 403", resp.StatusCode)
	}
	if resp := pat.post(fmt.Sprintf("%s/events/%d/delete", path, rules[0].ID), url.Values{"csrf": {patCSRF}}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("project admin delete: %d, want 403", resp.StatusCode)
	}

	if resp := e.post(fmt.Sprintf("%s/events/%d/delete", path, rules[0].ID), url.Values{"csrf": {csrf}}); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("delete: %d", resp.StatusCode)
	}
	log, err := e.st.AuditLog(ctx, store.AuditFilter{}, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, a := range log {
		actions = append(actions, a.Action)
	}
	if !strings.Contains(strings.Join(actions, ","), "event rule create") || !strings.Contains(strings.Join(actions, ","), "event rule delete") {
		t.Errorf("audit %v", actions)
	}
}

// A rule that corrects drift plans and applies as the schedule would, and
// the plan and the apply say which rule started them.
func TestEventRuleCorrects(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if err := e.st.SetKey(bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	exe, _ := os.Executable()
	repo, _ := gitServer(t, map[string]string{"main.tf": "# circuits\n"})
	pid, err := e.st.CreateProject(ctx, store.Project{Name: "fix", GitURL: repo, GitRef: "main", Path: ".", Conn3xPath: exe, Env: "CONN3X_FAKE=driftfix"})
	if err != nil {
		t.Fatal(err)
	}
	rule, secret, err := e.st.CreateEventRule(ctx, store.EventRule{ProjectID: pid, Name: "fixer", Mode: store.ModeCorrect, DebounceMinutes: 1})
	if err != nil {
		t.Fatal(err)
	}
	if code, out := hookPost(t, e.base, rule.ID, "{}", map[string]string{"Authorization": "Bearer " + hex.EncodeToString(secret)}); code != http.StatusAccepted || out["result"] != "started" {
		t.Fatalf("%d %v", code, out)
	}
	e.runner.Wait()
	for _, kind := range []string{store.KindPlan, store.KindApply} {
		rn, err := e.st.LastRun(ctx, pid, kind)
		if err != nil || rn.EventRule != "fixer" || rn.Status != store.StatusSucceeded {
			t.Errorf("%s: %+v, %v", kind, rn, err)
		}
	}
}

// A rule can limit its run to the host an alert names and pass variables
// from its labels. A value that isn't one host name, or alerts that
// disagree on a variable, start nothing.
func TestEventLimitAndVars(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if err := e.st.SetKey(bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	exe, _ := os.Executable()
	repo, _ := gitServer(t, map[string]string{"main.tf": "# circuits\n"})
	pid, err := e.st.CreateProject(ctx, store.Project{Name: "web", GitURL: repo, GitRef: "main", Path: ".", Conn3xPath: exe, Env: "CONN3X_FAKE=drift"})
	if err != nil {
		t.Fatal(err)
	}
	rule, secret, err := e.st.CreateEventRule(ctx, store.EventRule{ProjectID: pid, Name: "disk", Alertname: "DiskFull", LimitLabel: "instance", Vars: "mount=mountpoint", Mode: store.ModeReport, DebounceMinutes: 1})
	if err != nil {
		t.Fatal(err)
	}
	bearer := map[string]string{"Authorization": "Bearer " + hex.EncodeToString(secret)}
	alerts := func(as ...[2]string) string {
		var parts []string
		for _, a := range as {
			parts = append(parts, fmt.Sprintf(`{"status":"firing","labels":{"alertname":"DiskFull","instance":%q,"mountpoint":%q}}`, a[0], a[1]))
		}
		return `{"alerts":[` + strings.Join(parts, ",") + `]}`
	}
	for name, body := range map[string]string{
		"a glob":        alerts([2]string{"web*", "/var"}),
		"all":           alerts([2]string{"all", "/var"}),
		"a list":        alerts([2]string{"web1,web2", "/var"}),
		"no host":       alerts([2]string{"", "/var"}),
		"disagreement":  alerts([2]string{"web1:9100", "/var"}, [2]string{"web2:9100", "/srv"}),
		"no mountpoint": alerts([2]string{"web1:9100", ""}),
	} {
		if code, out := hookPost(t, e.base, rule.ID, body, bearer); code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d %v, want 422", name, code, out)
		}
	}
	code, out := hookPost(t, e.base, rule.ID, alerts([2]string{"web1:9100", "/var"}, [2]string{"web2:9100", "/var"}, [2]string{"web1:9100", "/var"}), bearer)
	if code != http.StatusAccepted || out["result"] != "started" {
		t.Fatalf("%d %v", code, out)
	}
	e.runner.Wait()
	runID := int64(out["run"].(float64))
	in, err := e.st.RunEventInput(ctx, runID)
	if err != nil || in.Limit != "=web1,=web2" || fmt.Sprint(in.Env) != "[TF_VAR_mount=/var]" {
		t.Errorf("input %+v, %v", in, err)
	}
	lines, _, err := e.st.Events(ctx, runID)
	if err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	for _, l := range lines {
		log.Write(l)
		log.WriteByte('\n')
	}
	if !strings.Contains(log.String(), "-limit==web1,=web2") {
		t.Errorf("the run didn't plan with -limit:\n%s", log.String())
	}

	// An alert about a host the project doesn't have checks nothing, so the
	// run fails rather than reading as clean.
	ghost, ghostSecret, err := e.st.CreateEventRule(ctx, store.EventRule{ProjectID: pid, Name: "ghost", Alertname: "DiskFull", LimitLabel: "instance", Vars: "mount=mountpoint", Mode: store.ModeReport, DebounceMinutes: 1})
	if err != nil {
		t.Fatal(err)
	}
	code, out = hookPost(t, e.base, ghost.ID, alerts([2]string{"ghost:9100", "/tmp"}), map[string]string{"Authorization": "Bearer " + hex.EncodeToString(ghostSecret)})
	if code != http.StatusAccepted || out["result"] != "started" {
		t.Fatalf("ghost: %d %v", code, out)
	}
	e.runner.Wait()
	rn, err := e.st.Run(ctx, int64(out["run"].(float64)))
	if err != nil || rn.Status == store.StatusSucceeded || !strings.Contains(rn.Error, "isn't in this project") {
		t.Errorf("an alert for a host not in the project: %+v, %v", rn, err)
	}

	// A grouped alert for web1 and a host the project lacks checks web1.
	// web1 drifted, so that stands, with a note naming the host that wasn't
	// checked. (A clean result fails instead: see limitUnmatched.)
	partial, partialSecret, err := e.st.CreateEventRule(ctx, store.EventRule{ProjectID: pid, Name: "partial", Alertname: "DiskFull", LimitLabel: "instance", Vars: "mount=mountpoint", Mode: store.ModeReport, DebounceMinutes: 1})
	if err != nil {
		t.Fatal(err)
	}
	code, out = hookPost(t, e.base, partial.ID, alerts([2]string{"web1:9100", "/tmp"}, [2]string{"phantom:9100", "/tmp"}), map[string]string{"Authorization": "Bearer " + hex.EncodeToString(partialSecret)})
	if code != http.StatusAccepted || out["result"] != "started" {
		t.Fatalf("partial: %d %v", code, out)
	}
	e.runner.Wait()
	rn, err = e.st.Run(ctx, int64(out["run"].(float64)))
	if err != nil || rn.Status != store.StatusSucceeded || rn.Outcome != store.OutcomeDrift {
		t.Errorf("an alert for web1, which drifted, and a host not in the project: %+v, %v", rn, err)
	}
	lines, _, err = e.st.Events(ctx, rn.ID)
	if err != nil {
		t.Fatal(err)
	}
	var partialLog strings.Builder
	for _, l := range lines {
		partialLog.Write(l)
	}
	if !strings.Contains(partialLog.String(), "phantom. They weren't checked") {
		t.Errorf("the run's log doesn't name phantom")
	}

	// With no drift on web1, the run fails, with no outcome stored, so
	// nothing shows it as clean.
	clean, err := e.st.CreateProject(ctx, store.Project{Name: "clean", GitURL: repo, GitRef: "main", Path: ".", Conn3xPath: exe, Env: "CONN3X_FAKE=drift\nCONN3X_FAKE_WEB1=clean"})
	if err != nil {
		t.Fatal(err)
	}
	cleanRule, cleanSecret, err := e.st.CreateEventRule(ctx, store.EventRule{ProjectID: clean, Name: "clean", Alertname: "DiskFull", LimitLabel: "instance", Vars: "mount=mountpoint", Mode: store.ModeReport, DebounceMinutes: 1})
	if err != nil {
		t.Fatal(err)
	}
	code, out = hookPost(t, e.base, cleanRule.ID, alerts([2]string{"web1:9100", "/tmp"}, [2]string{"phantom:9100", "/tmp"}), map[string]string{"Authorization": "Bearer " + hex.EncodeToString(cleanSecret)})
	if code != http.StatusAccepted || out["result"] != "started" {
		t.Fatalf("clean partial: %d %v", code, out)
	}
	e.runner.Wait()
	rn, err = e.st.Run(ctx, int64(out["run"].(float64)))
	if err != nil || rn.Status == store.StatusSucceeded || rn.Outcome != "" || !strings.Contains(rn.Error, "phantom") {
		t.Errorf("an alert for web1, clean, and a host not in the project: %+v, %v", rn, err)
	}
	if _, body := e.get(fmt.Sprintf("/runs/%d", rn.ID)); strings.Contains(body, "No drift") {
		t.Error("the run page says No drift for a run that didn't check phantom")
	}
}

// pushEvent is the shape of a GitHub push webhook, cut down.
func pushEvent(ref string, forced bool) string {
	return fmt.Sprintf(`{"ref":%q,"before":"6113728f27ae82c7b1a177c8d03f9e96e0adf246","after":"0000000000000000000000000000000000000000","base_ref":null,"created":false,"deleted":false,"forced":%t,
"repository":{"id":1296269,"node_id":"MDEwOlJlcG9zaXRvcnkxMjk2MjY5","name":"infra","full_name":"acme/infra","private":true,"owner":{"login":"acme","id":1},"topics":["iac"]},
"pusher":{"name":"octocat","email":"octocat@example.com"},"sender":{"login":"octocat","id":1},
"commits":[{"id":"0d1a26e67d8f5eaf1f6ba5c57fc3c7d91ac0fd1c","message":"Update main.tf","added":[],"removed":[],"modified":["main.tf"]}],
"head_commit":{"id":"0d1a26e67d8f5eaf1f6ba5c57fc3c7d91ac0fd1c","message":"Update main.tf"}}`, ref, forced)
}

// A JSON rule's PATH=VALUE lines compare strings, numbers as written and
// bools; an object, a list, null or a missing path never matches, and
// neither does a body that isn't JSON.
func TestMatchingJSON(t *testing.T) {
	body := []byte(pushEvent("refs/heads/main", false))
	for labels, want := range map[string]bool{
		"ref=refs/heads/main\nrepository.full_name=acme/infra": true,
		"ref=refs/heads/dev":                    false,
		"repository.id=1296269":                 true,
		"repository.id=1296270":                 false,
		"forced=false\nrepository.private=true": true,
		"forced=true":                           false,
		"repository=":                           false,
		"repository.owner=":                     false,
		"commits=":                              false,
		"repository.topics=":                    false,
		"base_ref=":                             false,
		"base_ref=null":                         false,
		"no.such.path=":                         false,
		"ref.deeper=":                           false,
	} {
		_, got := matchingJSON(store.EventRule{Payload: store.PayloadJSON, Labels: labels}, body)
		if got != want {
			t.Errorf("%q: matched %t, want %t", labels, got, want)
		}
	}
	if _, got := matchingJSON(store.EventRule{Payload: store.PayloadJSON, Labels: "ref=x"}, []byte("not json")); got {
		t.Error("a body that isn't JSON matched")
	}
}

// A JSON rule matches a GitHub push on its branch and repository and not
// another branch's, refuses a bearer token, and takes the host and
// variables from paths under the same checks as labels: one host name,
// and a value that reaches the run, and the plan after it, as TF_VAR_.
func TestEventJSON(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if err := e.st.SetKey(bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	exe, _ := os.Executable()
	repo, _ := gitServer(t, map[string]string{"main.tf": "# circuits\n"})
	pid, err := e.st.CreateProject(ctx, store.Project{Name: "web", GitURL: repo, GitRef: "main", Path: ".", Conn3xPath: exe, Env: "CONN3X_FAKE=driftfix"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()

	push, secret, err := e.st.CreateEventRule(ctx, store.EventRule{ProjectID: pid, Name: "push", Payload: store.PayloadJSON, Labels: "ref=refs/heads/main\nrepository.full_name=acme/infra", Mode: store.ModeReport, DebounceMinutes: 1})
	if err != nil {
		t.Fatal(err)
	}
	main := pushEvent("refs/heads/main", false)
	if code, out := hookPost(t, e.base, push.ID, main, map[string]string{"Authorization": "Bearer " + hex.EncodeToString(secret)}); code != http.StatusUnauthorized {
		t.Errorf("bearer token to a JSON rule: %d %v, want 401", code, out)
	}
	if code, out := hookPost(t, e.base, push.ID, pushEvent("refs/heads/dev", false), signed(secret, pushEvent("refs/heads/dev", false), "p1", now)); code != http.StatusAccepted || out["result"] != "no match" {
		t.Errorf("another branch: %d %v, want no match", code, out)
	}
	if code, out := hookPost(t, e.base, push.ID, main, signed(secret, main, "p2", now)); code != http.StatusAccepted || out["result"] != "started" {
		t.Errorf("main: %d %v, want started", code, out)
	}
	e.runner.Wait()

	rebuild, rebuildSecret, err := e.st.CreateEventRule(ctx, store.EventRule{ProjectID: pid, Name: "rebuild", Payload: store.PayloadJSON, Labels: "action=rebuild", LimitLabel: "client_payload.host", Vars: "app_version=client_payload.version", Mode: store.ModeCorrect, DebounceMinutes: 1})
	if err != nil {
		t.Fatal(err)
	}
	dispatch := func(host string) string {
		return `{"action":"rebuild","client_payload":{"host":` + host + `,"version":"1.4.2"}}`
	}
	for i, host := range []string{`"web*"`, `"all"`, `"web1,web2"`, `"web1 web2"`, `""`, `{"name":"web1"}`, `["web1"]`, `null`} {
		body := dispatch(host)
		if code, out := hookPost(t, e.base, rebuild.ID, body, signed(rebuildSecret, body, fmt.Sprintf("r%d", i), now)); code != http.StatusUnprocessableEntity {
			t.Errorf("host %s: %d %v, want 422", host, code, out)
		}
	}
	noVersion := `{"action":"rebuild","client_payload":{"host":"web1"}}`
	if code, out := hookPost(t, e.base, rebuild.ID, noVersion, signed(rebuildSecret, noVersion, "r-nov", now)); code != http.StatusUnprocessableEntity {
		t.Errorf("no version: %d %v, want 422", code, out)
	}
	body := dispatch(`"web1"`)
	code, out := hookPost(t, e.base, rebuild.ID, body, signed(rebuildSecret, body, "r-ok", now))
	if code != http.StatusAccepted || out["result"] != "started" {
		t.Fatalf("rebuild web1: %d %v", code, out)
	}
	e.runner.Wait()
	in, err := e.st.RunEventInput(ctx, int64(out["run"].(float64)))
	if err != nil || in.Limit != "=web1" || fmt.Sprint(in.Env) != "[TF_VAR_app_version=1.4.2]" {
		t.Errorf("input %+v, %v", in, err)
	}
	plan, err := e.st.LastRun(ctx, pid, store.KindPlan)
	if err != nil || plan.EventRule != "rebuild" {
		t.Fatalf("plan %+v, %v", plan, err)
	}
	lines, _, err := e.st.Events(ctx, plan.ID)
	if err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	for _, l := range lines {
		log.Write(l)
	}
	if !strings.Contains(log.String(), "var app_version=1.4.2") {
		t.Errorf("the plan didn't get TF_VAR_app_version:\n%s", log.String())
	}
}

// The form makes a JSON rule and refuses one with an alertname, with
// nothing to match, or with a path that isn't dotted keys.
func TestEventRuleFormJSON(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if err := e.st.SetKey(bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	e.login(t)
	exe, _ := os.Executable()
	path := e.createProject(t, "web", "https://example.com/r.git", ".", exe, "")
	csrf := e.csrf(path)
	ok := url.Values{"csrf": {csrf}, "name": {"push"}, "payload": {"json"}, "labels": {"ref=refs/heads/main\r\nrepository.full_name=acme/infra"}, "limit_label": {"client_payload.host"}, "vars": {"sha=head_commit.id"}, "mode": {"report"}, "debounce": {"5"}}
	if resp := e.post(path+"/events", ok); resp.StatusCode != http.StatusOK {
		t.Fatalf("create: %d", resp.StatusCode)
	}
	for _, bad := range []url.Values{
		{"name": {"x"}, "payload": {"xml"}, "labels": {"a=b"}},
		{"name": {"x"}, "payload": {"json"}, "alertname": {"DiskFull"}, "labels": {"a=b"}},
		{"name": {"x"}, "payload": {"json"}},
		{"name": {"x"}, "payload": {"json"}, "labels": {"commits[0].id=abc"}},
		{"name": {"x"}, "payload": {"json"}, "labels": {"a..b=c"}},
		{"name": {"x"}, "payload": {"json"}, "labels": {"$.ref=c"}},
		{"name": {"x"}, "payload": {"json"}, "labels": {"a=b"}, "limit_label": {"client_payload.host[0]"}},
		{"name": {"x"}, "payload": {"json"}, "labels": {"a=b"}, "vars": {"v={{.ref}}"}},
		{"name": {"x"}, "labels": {"repository.full_name=acme/infra"}},
	} {
		bad.Set("csrf", csrf)
		bad.Set("mode", "report")
		bad.Set("debounce", "5")
		if resp := e.post(path+"/events", bad); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%v: %d, want 400", bad, resp.StatusCode)
		}
	}
	pid, _ := strconv.ParseInt(strings.TrimPrefix(path, "/projects/"), 10, 64)
	rules, err := e.st.EventRules(ctx, pid)
	if err != nil || len(rules) != 1 || rules[0].Payload != store.PayloadJSON || rules[0].LimitLabel != "client_payload.host" || rules[0].Vars != "sha=head_commit.id" || len(rules[0].LabelPairs()) != 2 {
		t.Fatalf("rules %+v, %v", rules, err)
	}
	if _, page := e.get(path); !strings.Contains(page, "JSON: ref=refs/heads/main repository.full_name=acme/infra") {
		t.Error("the rules table doesn't show the JSON rule's paths")
	}
}

// githubSigned signs body as a GitHub repository webhook does: HMAC-SHA256
// of the body alone, keyed with the secret as typed into GitHub, which is
// the hex the UI shows.
func githubSigned(secret []byte, body, delivery string) map[string]string {
	mac := hmac.New(sha256.New, []byte(hex.EncodeToString(secret)))
	mac.Write([]byte(body))
	return map[string]string{"X-GitHub-Delivery": delivery, "X-GitHub-Event": "push", "X-Hub-Signature-256": "sha256=" + hex.EncodeToString(mac.Sum(nil))}
}

// githubAuthorized takes GitHub's own example from "Validating webhook
// deliveries", and nothing that differs from it in any part.
func TestGitHubAuthorized(t *testing.T) {
	key := []byte("It's a Secret to Everybody")
	body := []byte("Hello, World!")
	good := "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"
	h := func(sig, delivery string) http.Header {
		out := http.Header{}
		if sig != "" {
			out.Set("X-Hub-Signature-256", sig)
		}
		if delivery != "" {
			out.Set("X-GitHub-Delivery", delivery)
		}
		return out
	}
	if !githubAuthorized(h(good, "72d3162e-cc78-11e3-81ab-4c9367dc0958"), body, key) {
		t.Fatal("GitHub's own example was refused")
	}
	for name, c := range map[string]struct {
		h    http.Header
		body string
	}{
		"wrong signature":  {h("sha256=657107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17", "d1"), "Hello, World!"},
		"no signature":     {h("", "d1"), "Hello, World!"},
		"no sha256= ":      {h(strings.TrimPrefix(good, "sha256="), "d1"), "Hello, World!"},
		"sha1=":            {h("sha1="+strings.TrimPrefix(good, "sha256="), "d1"), "Hello, World!"},
		"bad hex":          {h("sha256=zz7107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17", "d1"), "Hello, World!"},
		"short":            {h(good[:len(good)-2], "d1"), "Hello, World!"},
		"empty":            {h("sha256=", "d1"), "Hello, World!"},
		"body changed":     {h(good, "d1"), "Hello, World?"},
		"no delivery ID":   {h(good, ""), "Hello, World!"},
		"bad delivery ID":  {h(good, "d.1"), "Hello, World!"},
		"long delivery ID": {h(good, strings.Repeat("a", 129)), "Hello, World!"},
	} {
		if githubAuthorized(c.h, []byte(c.body), key) {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A rule set to GitHub's signature takes a repository webhook straight:
// the body signed with X-Hub-Signature-256 and X-GitHub-Delivery. It
// refuses a wrong, missing or malformed signature, a body changed after
// signing, a delivery ID it has seen and a body it has seen under a new
// ID, and never falls back to the conn3x-ui scheme or a bearer token. A
// rule on the conn3x-ui scheme refuses GitHub's signature.
func TestEventGitHub(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if err := e.st.SetKey(bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	exe, _ := os.Executable()
	repo, _ := gitServer(t, map[string]string{"main.tf": "# circuits\n"})
	pid, err := e.st.CreateProject(ctx, store.Project{Name: "web", GitURL: repo, GitRef: "main", Path: ".", Conn3xPath: exe, Env: "CONN3X_FAKE=drift"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	gh, secret, err := e.st.CreateEventRule(ctx, store.EventRule{ProjectID: pid, Name: "gh", Payload: store.PayloadJSON, Signature: store.SignatureGitHub, Labels: "repository.full_name=acme/infra", Mode: store.ModeReport, DebounceMinutes: 1})
	if err != nil {
		t.Fatal(err)
	}
	if gh.Signature != store.SignatureGitHub {
		t.Fatalf("rule %+v", gh)
	}
	main, dev := pushEvent("refs/heads/main", false), pushEvent("refs/heads/dev", false)
	tamper := func(h map[string]string, k, v string) map[string]string { h[k] = v; return h }
	for name, c := range map[string]struct {
		body string
		h    map[string]string
	}{
		"wrong secret": {main, githubSigned([]byte("nope"), main, "g1")},
		"no signature": {main, map[string]string{"X-GitHub-Delivery": "g1"}},
		"no delivery ID": {main, func() map[string]string {
			h := githubSigned(secret, main, "g1")
			delete(h, "X-GitHub-Delivery")
			return h
		}()},
		"no sha256= prefix": {main, tamper(githubSigned(secret, main, "g1"), "X-Hub-Signature-256", strings.TrimPrefix(githubSigned(secret, main, "g1")["X-Hub-Signature-256"], "sha256="))},
		"bad hex":           {main, tamper(githubSigned(secret, main, "g1"), "X-Hub-Signature-256", "sha256=xyz")},
		"body changed":      {dev, githubSigned(secret, main, "g1")},
		"conn3x-ui scheme":  {main, signed(secret, main, "g1", now)},
		"bearer token":      {main, map[string]string{"Authorization": "Bearer " + hex.EncodeToString(secret)}},
		"raw secret as key": {main, func() map[string]string {
			mac := hmac.New(sha256.New, secret)
			mac.Write([]byte(main))
			return map[string]string{"X-GitHub-Delivery": "g1", "X-Hub-Signature-256": "sha256=" + hex.EncodeToString(mac.Sum(nil))}
		}()},
		"both, conn3x right": {main, func() map[string]string {
			h := signed(secret, main, "g1", now)
			h["X-GitHub-Delivery"] = "g1"
			h["X-Hub-Signature-256"] = "sha256=00"
			return h
		}()},
	} {
		if code, out := hookPost(t, e.base, gh.ID, c.body, c.h); code != http.StatusUnauthorized {
			t.Errorf("%s: %d %v, want 401", name, code, out)
		}
	}
	if code, out := hookPost(t, e.base, gh.ID, main, githubSigned(secret, main, "g1")); code != http.StatusAccepted || out["result"] != "started" {
		t.Fatalf("GitHub-signed push: %d %v, want started", code, out)
	}
	e.runner.Wait()
	if code, out := hookPost(t, e.base, gh.ID, dev, githubSigned(secret, dev, "g1")); code != http.StatusConflict {
		t.Errorf("reused X-GitHub-Delivery: %d %v, want 409", code, out)
	}
	// The delivery ID isn't signed, so a captured delivery sent again
	// under a new ID is caught by its body.
	if code, out := hookPost(t, e.base, gh.ID, main, githubSigned(secret, main, "g2")); code != http.StatusConflict {
		t.Errorf("same body, new delivery ID: %d %v, want 409", code, out)
	}
	if code, out := hookPost(t, e.base, gh.ID, dev, githubSigned(secret, dev, "g3")); code != http.StatusAccepted || out["result"] != "no match" && out["result"] != "folded" {
		t.Errorf("a new body and ID: %d %v", code, out)
	}

	// A rule on the conn3x-ui scheme, the default, refuses GitHub's
	// signature, JSON or Alertmanager.
	plain, plainSecret, err := e.st.CreateEventRule(ctx, store.EventRule{ProjectID: pid, Name: "plain", Payload: store.PayloadJSON, Labels: "repository.full_name=acme/infra", Mode: store.ModeReport, DebounceMinutes: 1})
	if err != nil || plain.Signature != store.SignatureConn3x {
		t.Fatalf("rule %+v, %v", plain, err)
	}
	if code, out := hookPost(t, e.base, plain.ID, main, githubSigned(plainSecret, main, "c1")); code != http.StatusUnauthorized {
		t.Errorf("GitHub-signed to a conn3x-ui rule: %d %v, want 401", code, out)
	}
	am, amSecret, err := e.st.CreateEventRule(ctx, store.EventRule{ProjectID: pid, Name: "am", Mode: store.ModeReport, DebounceMinutes: 1})
	if err != nil {
		t.Fatal(err)
	}
	if code, out := hookPost(t, e.base, am.ID, "{}", githubSigned(amSecret, "{}", "a1")); code != http.StatusUnauthorized {
		t.Errorf("GitHub-signed to an Alertmanager rule: %d %v, want 401", code, out)
	}
	if code, out := hookPost(t, e.base, plain.ID, main, signed(plainSecret, main, "c2", now)); code != http.StatusAccepted || out["result"] != "started" && out["result"] != "folded" {
		t.Errorf("conn3x-ui-signed to a conn3x-ui rule: %d %v", code, out)
	}
	e.runner.Wait()
}

// The form sets a JSON rule to GitHub's signature, refuses it on an
// Alertmanager rule and an unknown scheme, and a project admin who isn't a
// site admin can't make a rule with either scheme.
func TestEventRuleFormGitHub(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if err := e.st.SetKey(bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	e.login(t)
	exe, _ := os.Executable()
	path := e.createProject(t, "web", "https://example.com/r.git", ".", exe, "")
	pid, _ := strconv.ParseInt(strings.TrimPrefix(path, "/projects/"), 10, 64)
	csrf := e.csrf(path)
	rule := func(csrf, name, payload, sig string) url.Values {
		return url.Values{"csrf": {csrf}, "name": {name}, "payload": {payload}, "signature": {sig}, "labels": {"ref=refs/heads/main"}, "mode": {"report"}, "debounce": {"5"}}
	}
	if resp := e.post(path+"/events", rule(csrf, "gh", "json", "github")); resp.StatusCode != http.StatusOK {
		t.Fatalf("create: %d", resp.StatusCode)
	}
	if resp := e.post(path+"/events", rule(csrf, "plain", "json", "")); resp.StatusCode != http.StatusOK {
		t.Fatalf("create with no scheme: %d", resp.StatusCode)
	}
	for _, bad := range []url.Values{
		{"csrf": {csrf}, "name": {"x"}, "signature": {"github"}, "mode": {"report"}, "debounce": {"5"}},
		rule(csrf, "y", "json", "gitlab"),
		rule(csrf, "z", "json", "none"),
	} {
		if resp := e.post(path+"/events", bad); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%v: %d, want 400", bad, resp.StatusCode)
		}
	}
	rules, err := e.st.EventRules(ctx, pid)
	if err != nil || len(rules) != 2 || rules[0].Name != "gh" || rules[0].Signature != store.SignatureGitHub || rules[1].Signature != store.SignatureConn3x {
		t.Fatalf("rules %+v, %v", rules, err)
	}
	if _, page := e.get(path); !strings.Contains(page, "GitHub-signed") {
		t.Error("the rules table doesn't say the rule takes GitHub's signature")
	}

	uid, _ := e.st.CreateUser(ctx, "pat", "pw2")
	if err := e.st.SetRole(ctx, pid, uid, store.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	pat := newClient(t, e.base)
	pat.loginAs(t, "pat", "pw2")
	patCSRF := pat.csrf(path)
	for _, sig := range []string{"github", "conn3x"} {
		if resp := pat.post(path+"/events", rule(patCSRF, "pat-"+sig, "json", sig)); resp.StatusCode != http.StatusForbidden {
			t.Errorf("project admin, %s: %d, want 403", sig, resp.StatusCode)
		}
	}
	if rules, _ := e.st.EventRules(ctx, pid); len(rules) != 2 {
		t.Errorf("a project admin made a rule: %+v", rules)
	}
}
