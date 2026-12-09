// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package store

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"
)

// TestFleetScale times the fleet queries on a store filled as a real
// fleet would fill it over -fleet-retention's 90 days: per host, an apply
// and a drift check a day, five steps each, and the latest host and package
// facts. It's opt-in, FLEET_SCALE_HOSTS=500,2000, since it writes millions
// of rows (conn3xorg/conn3x#1769).
func TestFleetScale(t *testing.T) {
	env := os.Getenv("FLEET_SCALE_HOSTS")
	if env == "" {
		t.Skip("set FLEET_SCALE_HOSTS, such as 500,2000")
	}
	for _, n := range splitInts(t, env) {
		t.Run(strconv.Itoa(n), func(t *testing.T) { fleetScale(t, n) })
	}
}

func fleetScale(t *testing.T, hosts int) {
	ctx := context.Background()
	s := open(t)
	pid, err := s.CreateProject(ctx, Project{Name: "fleet", GitURL: "https://example.invalid/fleet.git", Path: "."})
	if err != nil {
		t.Fatal(err)
	}
	uid, err := s.CreateUser(ctx, "viewer", "a long enough password")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetRole(ctx, pid, uid, "viewer"); err != nil {
		t.Fatal(err)
	}
	pkgs := make([]any, 600)
	for i := range pkgs {
		pkgs[i] = map[string]any{"name": fmt.Sprintf("pkg%d", i), "version": "1.0"}
	}
	start := time.Now()
	for day := 0; day < 90; day++ {
		for _, kind := range []string{ResultApplied, ResultDrift} {
			run, err := s.CreateRun(ctx, pid, "apply", 0)
			if err != nil {
				t.Fatal(err)
			}
			res := make([]StepResult, 0, hosts*5)
			for h := 0; h < hosts; h++ {
				for st := 0; st < 5; st++ {
					res = append(res, StepResult{Host: fmt.Sprintf("web%04d", h), Step: fmt.Sprintf("web.step%d", st), Kind: kind, Action: "update", Outcome: "ok", Elapsed: 0.2})
				}
			}
			if err := s.SaveStepResults(ctx, run, pid, res); err != nil {
				t.Fatal(err)
			}
		}
	}
	for h := 0; h < hosts; h++ {
		host := fmt.Sprintf("web%04d", h)
		if err := s.SaveFacts(ctx, pid, host, "conn3x_host", map[string]any{"os_id": "rocky", "os_version": "10.1", "arch": "x86_64"}, 1); err != nil {
			t.Fatal(err)
		}
		if err := s.SaveFacts(ctx, pid, host, "conn3x_packages", map[string]any{"packages": pkgs}, 1); err != nil {
			t.Fatal(err)
		}
	}
	fill := time.Since(start)
	var size int64
	sizeQuery := "SELECT page_count * page_size FROM pragma_page_count(), pragma_page_size()"
	if s.db.pg {
		sizeQuery = "SELECT SUM(pg_total_relation_size(c.oid)) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = current_schema() AND c.relkind = 'r'"
	}
	if err := s.db.QueryRow(sizeQuery).Scan(&size); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d hosts: %d step results, filled in %s, database %d MB", hosts, hosts*5*2*90, fill.Round(time.Second), size>>20)

	time1 := func(name string, f func() (int, error)) {
		t.Helper()
		start := time.Now()
		n, err := f()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		t.Logf("  %-44s %8s  (%d rows)", name, time.Since(start).Round(time.Millisecond), n)
	}
	for _, who := range []struct {
		name string
		id   int64
	}{{"admin", 0}, {"viewer", uid}} {
		time1(who.name+": step results for one host", func() (int, error) {
			r, err := s.StepResults(ctx, who.id, ResultFilter{Host: "web0001"}, 100)
			return len(r), err
		})
		time1(who.name+": failed results, whole fleet", func() (int, error) {
			r, err := s.StepResults(ctx, who.id, ResultFilter{Outcome: "failed"}, 100)
			return len(r), err
		})
		time1(who.name+": hosts page summaries", func() (int, error) {
			r, err := s.HostSummaries(ctx, who.id)
			return len(r), err
		})
		time1(who.name+": hosts whose os_id is rocky", func() (int, error) {
			r, err := s.Hosts(ctx, who.id, []FactMatch{{Name: "os_id", Value: "rocky"}})
			return len(r), err
		})
	}
	time1("prune every result (all are from today)", func() (int, error) {
		n, err := s.PruneStepResults(ctx, time.Now().Add(24*time.Hour).Format(time.RFC3339))
		return int(n), err
	})
}

func splitInts(t *testing.T, s string) []int {
	var out []int
	for _, f := range filepathSplit(s) {
		n, err := strconv.Atoi(f)
		if err != nil {
			t.Fatalf("FLEET_SCALE_HOSTS: %v", err)
		}
		out = append(out, n)
	}
	return out
}

func filepathSplit(s string) []string {
	var out []string
	cur := ""
	for _, c := range s {
		if c == ',' {
			out = append(out, cur)
			cur = ""
			continue
		}
		cur += string(c)
	}
	return append(out, cur)
}
