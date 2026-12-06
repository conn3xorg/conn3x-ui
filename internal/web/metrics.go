// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package web

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/conn3xorg/conn3x-ui/internal/store"
)

// healthz answers 200 when the store answers a trivial query, and 503
// when it doesn't, with nothing else, so a load balancer can ask it with
// no sign-in and learn nothing more.
func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := s.Store.Ping(ctx); err != nil {
		s.Log.Printf("healthz: %v", err)
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprint(w, "unavailable")
		return
	}
	fmt.Fprint(w, "ok")
}

// eventCounts counts event requests by rule ID and result, since the store
// keeps no record of the ones that start nothing. Rule ID 0 is a request
// for no rule there is, so made-up IDs can't add series.
type eventCounts struct {
	mu sync.Mutex
	n  map[eventKey]uint64
}

type eventKey struct {
	rule   int64
	result string
}

func (c *eventCounts) add(rule int64, result string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n == nil {
		c.n = map[eventKey]uint64{}
	}
	c.n[eventKey{rule, result}]++
}

func (c *eventCounts) snapshot() map[eventKey]uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[eventKey]uint64, len(c.n))
	for k, v := range c.n {
		out[k] = v
	}
	return out
}

// metrics serves the Prometheus text format, when it's turned on, to an
// API token a site admin made: the metrics name every project, so no
// lesser token reads them, and no session cookie does either.
func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	if !s.Metrics {
		http.NotFound(w, r)
		return
	}
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "send a site admin's API token as a bearer token", http.StatusUnauthorized)
		return
	}
	u, _, err := s.Store.TokenUser(r.Context(), strings.TrimSpace(tok))
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.Log.Printf("metrics token: %v", err)
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "that token is unknown, expired or revoked", http.StatusUnauthorized)
		return
	}
	if !u.Admin {
		http.Error(w, "only a site admin's token can read the metrics, since they name every project", http.StatusForbidden)
		return
	}
	body, err := s.exposition(r.Context())
	if err != nil {
		s.Log.Printf("metrics: %v", err)
		http.Error(w, "the metrics couldn't be read", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(body)
}

// results maps a finished run's status to its result label.
var results = map[string]string{store.StatusSucceeded: "success", store.StatusFailed: "failed", store.StatusCancelled: "cancelled"}

// exposition writes every metric, read from the store now, but for the
// event request counts.
func (s *Server) exposition(ctx context.Context) ([]byte, error) {
	runs, err := s.Store.RunCounts(ctx)
	if err != nil {
		return nil, err
	}
	drift, err := s.Store.DriftHosts(ctx)
	if err != nil {
		return nil, err
	}
	waiting, err := s.Store.ApprovalsWaiting(ctx)
	if err != nil {
		return nil, err
	}
	rules, err := s.Store.RuleNames(ctx)
	if err != nil {
		return nil, err
	}
	var m expo

	m.family("conn3x_ui_build_info", "gauge", "Always 1, labelled with the conn3x-ui release.")
	m.sample("conn3x_ui_build_info", 1, "version", cmp.Or(s.Version, "dev"))

	m.family("conn3x_ui_runs_total", "counter", "Finished runs by project, kind (plan, apply, drift) and result (success, failed, cancelled).")
	for _, c := range runs {
		if res, ok := results[c.Status]; ok {
			m.sample("conn3x_ui_runs_total", float64(c.Runs), "project", c.Project, "kind", c.Kind, "result", res)
		}
	}
	type pk struct{ project, kind string }
	sum, count := map[pk]float64{}, map[pk]int64{}
	var order []pk
	var queued, running int64
	for _, c := range runs {
		switch c.Status {
		case store.StatusQueued:
			queued += c.Runs
		case store.StatusRunning:
			running += c.Runs
		default:
			k := pk{c.Project, c.Kind}
			if _, ok := count[k]; !ok {
				order = append(order, k)
			}
			sum[k] += c.Seconds
			count[k] += c.Timed
		}
	}
	m.family("conn3x_ui_run_duration_seconds", "summary", "Time finished runs took from start to finish, by project and kind.")
	for _, k := range order {
		m.sample("conn3x_ui_run_duration_seconds_sum", sum[k], "project", k.project, "kind", k.kind)
		m.sample("conn3x_ui_run_duration_seconds_count", float64(count[k]), "project", k.project, "kind", k.kind)
	}
	m.family("conn3x_ui_runs_queued", "gauge", "Runs waiting to start.")
	m.sample("conn3x_ui_runs_queued", float64(queued))
	m.family("conn3x_ui_runs_running", "gauge", "Runs running now.")
	m.sample("conn3x_ui_runs_running", float64(running))

	m.family("conn3x_ui_drift_hosts", "gauge", "Hosts the project's latest finished drift check found drifted.")
	for _, c := range drift {
		m.sample("conn3x_ui_drift_hosts", float64(c.N), "project", c.Project)
	}
	m.family("conn3x_ui_approvals_waiting", "gauge", "1 when the project's newest plan would change a host and waits for an approver to apply it.")
	for _, c := range waiting {
		m.sample("conn3x_ui_approvals_waiting", float64(c.N), "project", c.Project)
	}

	m.family("conn3x_ui_event_requests_total", "counter", "Requests to event rules since the UI started, by project, rule and result (started, folded, no_match, refused, error). A request for no rule there is has empty project and rule.")
	counts := s.events.snapshot()
	keys := make([]eventKey, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	// Sorted so the same counts always read the same.
	slices.SortFunc(keys, func(a, b eventKey) int {
		return cmp.Or(cmp.Compare(a.rule, b.rule), strings.Compare(a.result, b.result))
	})
	for _, k := range keys {
		names, ok := rules[k.rule]
		if !ok && k.rule != 0 {
			continue // a rule deleted since
		}
		m.sample("conn3x_ui_event_requests_total", float64(counts[k]), "project", names[0], "rule", names[1], "result", k.result)
	}
	return []byte(m.String()), nil
}

// expo builds the Prometheus text exposition format, version 0.0.4.
type expo struct{ strings.Builder }

func (m *expo) family(name, typ, help string) {
	fmt.Fprintf(m, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
}

// sample writes one line; labels are name, value pairs.
func (m *expo) sample(name string, v float64, labels ...string) {
	m.WriteString(name)
	for i := 0; i+1 < len(labels); i += 2 {
		if i == 0 {
			m.WriteByte('{')
		} else {
			m.WriteByte(',')
		}
		m.WriteString(labels[i] + `="` + labelEscaper.Replace(labels[i+1]) + `"`)
	}
	if len(labels) > 0 {
		m.WriteByte('}')
	}
	m.WriteString(" " + strconv.FormatFloat(v, 'g', -1, 64) + "\n")
}

// labelEscaper escapes a label value as the format requires: backslash,
// double quote and line feed.
var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
