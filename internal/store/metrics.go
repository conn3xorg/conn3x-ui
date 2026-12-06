// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package store

import "context"

// The queries behind /metrics; TestMetricsQueryPlans checks each reads
// indexes rather than whole tables. A project's latest drift check or plan
// is found by walking runs_project back from its newest run; INDEXED BY
// keeps ANALYZE from picking runs_counts, which would sort every one of
// the project's runs of that kind.
const (
	runCountsQuery = `SELECT p.name, r.kind, r.status, COUNT(*),
		COUNT(r.started_at IS NOT NULL AND r.finished_at IS NOT NULL OR NULL),
		COALESCE(SUM(unixepoch(r.finished_at) - unixepoch(r.started_at)), 0)
		FROM runs r JOIN projects p ON p.id = r.project_id
		GROUP BY r.project_id, r.kind, r.status`
	driftHostsQuery = `SELECT name, (SELECT COUNT(*) FROM run_hosts h WHERE h.run_id = last AND h.outcome = 'drift')
		FROM (SELECT p.name, (SELECT id FROM runs INDEXED BY runs_project WHERE project_id = p.id AND kind = 'drift' AND outcome != '' ORDER BY id DESC LIMIT 1) AS last FROM projects p)
		WHERE last IS NOT NULL ORDER BY name`
	approvalsQuery = `SELECT p.name, COALESCE((SELECT r.status = 'succeeded'
			AND NOT EXISTS (SELECT 1 FROM runs a WHERE a.plan_run_id = r.id)
			AND EXISTS (SELECT 1 FROM run_hosts h WHERE h.run_id = r.id AND h.outcome = 'changes')
		FROM runs r INDEXED BY runs_project WHERE r.project_id = p.id AND r.kind = 'plan' ORDER BY r.id DESC LIMIT 1), 0)
		FROM projects p ORDER BY p.name`
)

// Ping answers a trivial query, so a health check knows the store works.
func (s *Store) Ping(ctx context.Context) error {
	var n int
	return s.db.QueryRowContext(ctx, "SELECT 1").Scan(&n)
}

// RunCount is how many of a project's runs of one kind have one status,
// and, of those that started and finished, how many and the seconds they
// took in all.
type RunCount struct {
	Project, Kind, Status string
	Runs, Timed           int64
	Seconds               float64
}

// RunCounts counts every run by project, kind and status. It reads only
// the runs_counts index, never the runs themselves.
func (s *Store) RunCounts(ctx context.Context) ([]RunCount, error) {
	rows, err := s.db.QueryContext(ctx, runCountsQuery)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RunCount
	for rows.Next() {
		var c RunCount
		if err := rows.Scan(&c.Project, &c.Kind, &c.Status, &c.Runs, &c.Timed, &c.Seconds); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ProjectCount is a number about one project.
type ProjectCount struct {
	Project string
	N       int64
}

// DriftHosts is, for each project with a finished drift check, how many
// hosts its latest one found drifted.
func (s *Store) DriftHosts(ctx context.Context) ([]ProjectCount, error) {
	return s.projectCounts(ctx, driftHostsQuery)
}

// ApprovalsWaiting is, for each project, 1 when its newest plan succeeded,
// would change a host and hasn't been applied, which is when an approver
// could apply it, and 0 otherwise.
func (s *Store) ApprovalsWaiting(ctx context.Context) ([]ProjectCount, error) {
	return s.projectCounts(ctx, approvalsQuery)
}

func (s *Store) projectCounts(ctx context.Context, query string) ([]ProjectCount, error) {
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ProjectCount
	for rows.Next() {
		var c ProjectCount
		if err := rows.Scan(&c.Project, &c.N); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// RuleNames is each event rule's project name and rule name, by rule ID.
func (s *Store) RuleNames(ctx context.Context) (map[int64][2]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT r.id, p.name, r.name FROM event_rules r JOIN projects p ON p.id = r.project_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][2]string{}
	for rows.Next() {
		var id int64
		var n [2]string
		if err := rows.Scan(&id, &n[0], &n[1]); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}
