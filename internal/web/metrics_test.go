// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package web

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/conn3xorg/conn3x-ui/internal/store"
)

// /healthz needs no sign-in, says ok while the store answers, and 503 with
// nothing more once it doesn't.
func TestHealthz(t *testing.T) {
	e := setup(t)
	resp, body := e.get("/healthz")
	if resp.StatusCode != http.StatusOK || body != "ok" {
		t.Errorf("healthy: %d %q", resp.StatusCode, body)
	}
	if code := api(t, e.base, "POST", "/healthz", ""); code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", code)
	}
	e.st.Close()
	resp, body = e.get("/healthz")
	if resp.StatusCode != http.StatusServiceUnavailable || body != "unavailable" {
		t.Errorf("closed store: %d %q", resp.StatusCode, body)
	}
}

// scrape gets /metrics with a bearer token, or none, and returns the
// status and body.
func scrape(t *testing.T, base, token string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", base+"/metrics", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// /metrics is off until it's turned on, and then takes only a site
// admin's token, read or run, and never the session cookie.
func TestMetricsAuth(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	admin, _ := e.st.UserNamed(ctx, "admin")
	adminRead, err := e.st.CreateAPIToken(ctx, admin.ID, "prometheus", 30, store.ScopeRead, 0)
	if err != nil {
		t.Fatal(err)
	}
	adminRun, _ := e.st.CreateAPIToken(ctx, admin.ID, "ci", 30, store.ScopeRun, 0)
	bob, _ := e.st.CreateUser(ctx, "bob", "pw")
	bobRead, _ := e.st.CreateAPIToken(ctx, bob, "mine", 30, store.ScopeRead, 0)

	if code, _ := scrape(t, e.base, adminRead); code != http.StatusNotFound {
		t.Errorf("off: %d, want 404", code)
	}
	e.srv.Metrics = true
	for name, c := range map[string]struct {
		token string
		want  int
	}{
		"no token":        {"", http.StatusUnauthorized},
		"wrong token":     {"c3ui_" + strings.Repeat("A", 43), http.StatusUnauthorized},
		"not an admin":    {bobRead, http.StatusForbidden},
		"admin read":      {adminRead, http.StatusOK},
		"admin run token": {adminRun, http.StatusOK},
	} {
		if code, body := scrape(t, e.base, c.token); code != c.want {
			t.Errorf("%s: %d, want %d: %s", name, code, c.want, body)
		}
	}
	// A signed-in admin's browser gets nothing: the cookie isn't read.
	e.login(t)
	if resp, _ := e.get("/metrics"); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("session cookie: %d, want 401", resp.StatusCode)
	}
	// A token whose user stops being a site admin stops working.
	if err := e.st.SetUser(ctx, admin.ID, false, false); err != nil {
		t.Fatal(err)
	}
	if code, _ := scrape(t, e.base, adminRead); code != http.StatusForbidden {
		t.Errorf("admin no more: %d, want 403", code)
	}
}

// A plan and a drift check show in the metrics, under project names that
// need escaping, and the output keeps to the text format.
func TestMetricsRuns(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.srv.Metrics = true
	e.srv.Version = "1.2.3"
	admin, _ := e.st.UserNamed(ctx, "admin")
	tok, _ := e.st.CreateAPIToken(ctx, admin.ID, "prometheus", 30, store.ScopeRead, 0)
	exe, _ := os.Executable()
	repo, _ := gitServer(t, map[string]string{"main.tf": "# circuits\n"})
	e.login(t)

	const awkward = "we\"b \\ prod\nline two"
	const label = `we\"b \\ prod\nline two`
	planned := e.createProject(t, awkward, repo, ".", exe, "CONN3X_FAKE=plan\n")
	drifted := e.createProject(t, "drifted", repo, ".", exe, "CONN3X_FAKE=drift\n")

	_, before := scrape(t, e.base, tok)
	checkExposition(t, before)
	if strings.Contains(before, "conn3x_ui_runs_total{") {
		t.Errorf("runs before any ran:\n%s", before)
	}
	for _, want := range []string{
		`conn3x_ui_build_info{version="1.2.3"} 1`,
		"conn3x_ui_runs_queued 0",
		"conn3x_ui_runs_running 0",
		`conn3x_ui_approvals_waiting{project="` + label + `"} 0`,
	} {
		if !strings.Contains(before, want+"\n") {
			t.Errorf("before: lacks %s:\n%s", want, before)
		}
	}

	e.plan(t, planned)
	e.follow(t, drifted+"/drift")
	_, after := scrape(t, e.base, tok)
	checkExposition(t, after)
	for _, want := range []string{
		`conn3x_ui_runs_total{project="` + label + `",kind="plan",result="success"} 1`,
		`conn3x_ui_run_duration_seconds_count{project="` + label + `",kind="plan"} 1`,
		`conn3x_ui_runs_total{project="drifted",kind="drift",result="success"} 1`,
		`conn3x_ui_drift_hosts{project="drifted"} 1`,
		`conn3x_ui_approvals_waiting{project="` + label + `"} 1`,
		`conn3x_ui_approvals_waiting{project="drifted"} 0`,
	} {
		if !strings.Contains(after, want+"\n") {
			t.Errorf("after: lacks %s:\n%s", want, after)
		}
	}
	// The sum is whole seconds from the store's timestamps, so a quick
	// run can take 0; it has to be there and not negative.
	m := regexp.MustCompile(`(?m)^conn3x_ui_run_duration_seconds_sum\{project="` + regexp.QuoteMeta(label) + `",kind="plan"\} (\S+)$`).FindStringSubmatch(after)
	if m == nil {
		t.Fatalf("no plan duration sum:\n%s", after)
	}
	if v, err := strconv.ParseFloat(m[1], 64); err != nil || v < 0 {
		t.Errorf("duration sum %q", m[1])
	}
}

// Event requests are counted by rule and result; one for a rule that
// doesn't exist is counted with no rule, so made-up IDs add no series.
func TestMetricsEvents(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.srv.Metrics = true
	if err := e.st.SetKey(bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	admin, _ := e.st.UserNamed(ctx, "admin")
	tok, _ := e.st.CreateAPIToken(ctx, admin.ID, "prometheus", 30, store.ScopeRead, 0)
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
	disk, diskSecret, err := e.st.CreateEventRule(ctx, store.EventRule{ProjectID: pid, Name: "disk", Alertname: "DiskFull", Mode: store.ModeReport, DebounceMinutes: 10})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	hookPost(t, e.base, anyRule.ID, "{}", nil)                              // refused: unsigned
	hookPost(t, e.base, 9999, "{}", signed(secret, "{}", "x", now))         // refused: no such rule
	hookPost(t, e.base, 8888, "{}", signed(secret, "{}", "y", now))         // refused: no such rule
	hookPost(t, e.base, anyRule.ID, "{}", signed(secret, "{}", "d1", now))  // started
	hookPost(t, e.base, anyRule.ID, "{}", signed(secret, "{}", "d2", now))  // folded
	hookPost(t, e.base, disk.ID, "{}", signed(diskSecret, "{}", "d3", now)) // no match
	hookPost(t, e.base, anyRule.ID, "{}", signed(secret, "{}", "d1", now))  // refused: replay
	e.runner.Wait()

	_, body := scrape(t, e.base, tok)
	checkExposition(t, body)
	for _, want := range []string{
		`conn3x_ui_event_requests_total{project="",rule="",result="refused"} 2`,
		`conn3x_ui_event_requests_total{project="web",rule="any",result="refused"} 2`,
		`conn3x_ui_event_requests_total{project="web",rule="any",result="started"} 1`,
		`conn3x_ui_event_requests_total{project="web",rule="any",result="folded"} 1`,
		`conn3x_ui_event_requests_total{project="web",rule="disk",result="no_match"} 1`,
	} {
		if !strings.Contains(body, want+"\n") {
			t.Errorf("lacks %s:\n%s", want, body)
		}
	}
	// A deleted rule's counts go with it.
	if _, err := e.st.DeleteEventRule(ctx, pid, disk.ID); err != nil {
		t.Fatal(err)
	}
	if _, body := scrape(t, e.base, tok); strings.Contains(body, `rule="disk"`) {
		t.Errorf("a deleted rule is still counted:\n%s", body)
	}
}

func TestLabelEscaping(t *testing.T) {
	var m expo
	m.sample("x", 1, "a", "q\"b\\n\nz")
	if got, want := m.String(), `x{a="q\"b\\n\nz"} 1`+"\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

var (
	metricName = `[a-zA-Z_:][a-zA-Z0-9_:]*`
	helpLine   = regexp.MustCompile(`^# HELP (` + metricName + `) [^\n]+$`)
	typeLine   = regexp.MustCompile(`^# TYPE (` + metricName + `) (counter|gauge|summary|histogram|untyped)$`)
	labelValue = `"(?:[^"\\\n]|\\[\\"n])*"`
	labelPair  = `[a-zA-Z_][a-zA-Z0-9_]*=` + labelValue
	sampleLine = regexp.MustCompile(`^(` + metricName + `)(\{` + labelPair + `(?:,` + labelPair + `)*\})? (\S+)$`)
)

// checkExposition holds body to the Prometheus text format, version 0.0.4,
// strictly: every line a HELP, TYPE or sample; each family declared once,
// before its samples; each sample of a declared family, with escaped label
// values, a float value, and no series twice.
func checkExposition(t *testing.T, body string) {
	t.Helper()
	if !strings.HasSuffix(body, "\n") {
		t.Error("the last line has no line feed")
	}
	types := map[string]string{}
	series := map[string]bool{}
	current := ""
	for i, l := range strings.Split(strings.TrimSuffix(body, "\n"), "\n") {
		switch {
		case helpLine.MatchString(l):
			name := helpLine.FindStringSubmatch(l)[1]
			if _, ok := types[name]; ok {
				t.Errorf("line %d: %s declared twice", i+1, name)
			}
			current = name
		case typeLine.MatchString(l):
			m := typeLine.FindStringSubmatch(l)
			if m[1] != current {
				t.Errorf("line %d: TYPE for %s after HELP for %s", i+1, m[1], current)
			}
			types[m[1]] = m[2]
		default:
			m := sampleLine.FindStringSubmatch(l)
			if m == nil {
				t.Errorf("line %d isn't a HELP, TYPE or sample: %q", i+1, l)
				continue
			}
			family := m[1]
			if types[current] == "summary" {
				family = strings.TrimSuffix(strings.TrimSuffix(family, "_sum"), "_count")
			}
			if family != current || types[current] == "" {
				t.Errorf("line %d: %s isn't of the family declared above, %s", i+1, m[1], current)
			}
			if _, err := strconv.ParseFloat(m[3], 64); err != nil {
				t.Errorf("line %d: value %q", i+1, m[3])
			}
			if series[m[1]+m[2]] {
				t.Errorf("line %d: %s%s twice", i+1, m[1], m[2])
			}
			series[m[1]+m[2]] = true
		}
	}
}
