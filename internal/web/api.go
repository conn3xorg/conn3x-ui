// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/conn3xorg/conn3x-ui/internal/run"
	"github.com/conn3xorg/conn3x-ui/internal/store"
)

// The fleet store's read-only API, for the questions PuppetDB answers:
// which hosts have a fact, what changed on a host, which steps failed. It
// takes the same sign-in as the pages, and shows only the projects the
// person can view.

// apiLimit is the most step results one request returns.
const apiLimit = 1000

func apiError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func apiJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// viewer is who the fleet store answers for: 0 for a site admin, who sees
// every project.
func viewer(r *http.Request) int64 {
	if u := sess(r).user; !u.Admin {
		return u.ID
	}
	return 0
}

// apiHosts lists hosts with their latest facts. Each fact=name:value must
// match, as os_id:rocky, or packages:openssl for a host that has it.
func (s *Server) apiHosts(w http.ResponseWriter, r *http.Request) {
	var match []store.FactMatch
	for _, f := range r.URL.Query()["fact"] {
		name, value, ok := strings.Cut(f, ":")
		if !ok || name == "" {
			apiError(w, http.StatusBadRequest, "fact is name:value, such as os_id:rocky")
			return
		}
		match = append(match, store.FactMatch{Name: name, Value: value})
	}
	hosts, err := s.Store.Hosts(r.Context(), viewer(r), match)
	if err != nil {
		s.Log.Printf("api: %v", err)
		apiError(w, http.StatusInternalServerError, "the fleet store couldn't be read")
		return
	}
	apiJSON(w, map[string]any{"hosts": hosts})
}

// apiHostChanges lists what was applied to a host, and what drifted there,
// since a time or date, newest first.
func (s *Server) apiHostChanges(w http.ResponseWriter, r *http.Request) {
	s.apiResults(w, r, store.ResultFilter{Host: r.PathValue("host"), Since: r.URL.Query().Get("since")})
}

// apiSteps lists step results by circuit, host, outcome, kind and time.
func (s *Server) apiSteps(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.apiResults(w, r, store.ResultFilter{Host: q.Get("host"), Circuit: q.Get("circuit"), Outcome: q.Get("outcome"), Kind: q.Get("kind"), Since: q.Get("since")})
}

func (s *Server) apiResults(w http.ResponseWriter, r *http.Request, f store.ResultFilter) {
	results, err := s.Store.StepResults(r.Context(), viewer(r), f, apiLimit)
	if err != nil {
		s.Log.Printf("api: %v", err)
		apiError(w, http.StatusInternalServerError, "the fleet store couldn't be read")
		return
	}
	apiJSON(w, map[string]any{"results": results, "truncated": len(results) == apiLimit})
}

// apiRunStatus returns the run page's state and summary, without its output.
func (s *Server) apiRunStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rn, err := s.Store.Run(ctx, id(r))
	if err == nil {
		var role string
		role, err = s.role(r, rn.ProjectID)
		if err == nil && !store.RoleAtLeast(role, store.RoleViewer) {
			err = store.ErrNotFound
		}
	}
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "no such run")
		return
	}
	if err != nil {
		s.Log.Printf("api: %v", err)
		apiError(w, http.StatusInternalServerError, "the run couldn't be read")
		return
	}

	out := map[string]any{
		"status": rn.Status, "started_at": nil, "finished_at": nil, "url": s.runURL(rn.ID),
	}
	if rn.StartedAt.Valid {
		out["started_at"] = rn.StartedAt.String
	}
	if rn.FinishedAt.Valid {
		out["finished_at"] = rn.FinishedAt.String
	}
	if rn.Outcome != "" {
		out["outcome"] = rn.Outcome
	}
	if rn.Limit != "" {
		out["limit"] = rn.Limit
	}
	if rn.Finished() {
		lines, _, err := s.Store.Events(ctx, rn.ID)
		if err != nil {
			s.Log.Printf("api: %v", err)
			apiError(w, http.StatusInternalServerError, "the run couldn't be read")
			return
		}
		if summary := run.Group(lines).Summary; summary != nil {
			out["changes"] = map[string]int{
				"add": summary.Add, "change": summary.Change, "destroy": summary.Remove, "import": summary.Import,
			}
		}
	}
	apiJSON(w, out)
}

func (s *Server) runURL(runID int64) string {
	return strings.TrimRight(s.Runner.PublicURL, "/") + fmt.Sprintf("/runs/%d", runID)
}

// maxAPIBody is the largest body a request to start a run may send.
const maxAPIBody = 64 << 10

func (s *Server) apiPlan(w http.ResponseWriter, r *http.Request) {
	s.apiStart(w, r, store.KindPlan)
}

func (s *Server) apiDrift(w http.ResponseWriter, r *http.Request) {
	s.apiStart(w, r, store.KindDrift)
}

// apiStart starts a plan or a drift check of a project, as the user the
// token acts for, with their role on it now: planner or above, as in the
// browser. A token bound to a project starts runs only there. A plan may
// take {"variables": {...}, "limit": "..."}, held to the project's list
// and Conn3x's host pattern grammar as in the browser. Nothing here applies:
// a plan still waits for someone to approve it.
func (s *Server) apiStart(w http.ResponseWriter, r *http.Request, kind string) {
	se := sess(r)
	if se.api.ProjectID != 0 && se.api.ProjectID != id(r) {
		apiError(w, http.StatusForbidden, "this token can only start runs on "+se.api.ProjectName)
		return
	}
	p, err := s.Store.Project(r.Context(), id(r))
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "no such project")
		return
	}
	role := ""
	if err == nil {
		role, err = s.role(r, p.ID)
	}
	if err != nil {
		s.Log.Printf("api: %v", err)
		apiError(w, http.StatusInternalServerError, "the project couldn't be read")
		return
	}
	if !store.RoleAtLeast(role, store.RolePlanner) {
		apiError(w, http.StatusForbidden, fmt.Sprintf("that needs the %s role on %s", store.RolePlanner, p.Name))
		return
	}
	var body struct {
		Variables map[string]string `json:"variables"`
		Limit     string            `json:"limit"`
	}
	limit := ""
	if kind == store.KindPlan {
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAPIBody))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			apiError(w, http.StatusBadRequest, "the body is JSON, such as {\"variables\": {\"app_version\": \"1.4.2\"}, \"limit\": \"web*\"}, or empty: "+err.Error())
			return
		}
		limit, err = run.ValidatePlanLimit(body.Limit)
		if err != nil {
			apiError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	var runID int64
	detail := ""
	if kind == store.KindPlan {
		runID, err = s.Runner.StartPlan(r.Context(), p, se.user.ID, body.Variables, limit)
		if env, _ := run.PlanVarEnv(p, body.Variables); len(env) > 0 {
			detail = fmt.Sprintf(" with %q", env)
		}
		if limit != "" {
			detail += fmt.Sprintf(", limited to %q", limit)
		}
	} else {
		runID, err = s.Runner.StartDrift(r.Context(), p, se.user.ID)
	}
	if errors.Is(err, run.ErrPlanVar) {
		apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		s.Log.Printf("api: %v", err)
		apiError(w, http.StatusInternalServerError, "the run couldn't be started")
		return
	}
	action := map[string]string{store.KindPlan: "plan", store.KindDrift: "drift check"}[kind]
	if se.api.ID != 0 {
		detail += fmt.Sprintf(", by API token %q", se.api.Name)
	}
	s.audit(r.Context(), se.user, p, action, fmt.Sprintf("run %d%s", runID, detail))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]any{"run_id": runID, "url": s.runURL(runID)})
}
