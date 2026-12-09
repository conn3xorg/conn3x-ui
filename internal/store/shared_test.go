// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package store

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

// openShared is open on PostgreSQL, skipping the test on SQLite, which
// one instance has to itself.
func openShared(t *testing.T) *Store {
	t.Helper()
	if os.Getenv("CONN3X_UI_TEST_POSTGRES") == "" {
		t.Skip("set CONN3X_UI_TEST_POSTGRES")
	}
	return open(t)
}

func TestLeaseOnSQLite(t *testing.T) {
	s, err := Open(t.TempDir() + "/ui.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	// One instance: everybody has every lease.
	for _, holder := range []string{"a", "b"} {
		if ok, err := s.Lease(ctx, "schedule", holder, time.Minute); !ok || err != nil {
			t.Errorf("%s: %v %v", holder, ok, err)
		}
	}
	if s.Shared() || s.Release(ctx, "schedule", "a") != nil {
		t.Error("SQLite is shared, or a release failed")
	}
}

func TestLease(t *testing.T) {
	s := openShared(t)
	ctx := context.Background()
	lease := func(holder string, ttl time.Duration) bool {
		t.Helper()
		ok, err := s.Lease(ctx, "project 1", holder, ttl)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !lease("a", time.Hour) || lease("b", time.Hour) || !lease("a", 50*time.Millisecond) {
		t.Fatal("a takes and renews the lease, and b waits")
	}
	time.Sleep(100 * time.Millisecond)
	if !lease("b", time.Hour) || lease("a", time.Hour) {
		t.Fatal("once a's lease expired, b takes it, and a can't renew")
	}
	if err := s.Release(ctx, "project 1", "a"); err != nil || lease("a", time.Hour) {
		t.Fatal("a released b's lease")
	}
	if err := s.Release(ctx, "project 1", "b"); err != nil || !lease("a", time.Hour) {
		t.Fatal("b's release didn't free the lease")
	}
	if ok, err := s.Lease(ctx, "schedule", "b", time.Hour); !ok || err != nil {
		t.Fatalf("leases with other names are separate: %v %v", ok, err)
	}
}

func TestRequestCancel(t *testing.T) {
	s := openShared(t)
	ctx := context.Background()
	pid, err := s.CreateProject(ctx, Project{Name: "web", GitURL: "https://example.com/r.git", GitRef: "main", Path: ".", Conn3xPath: "conn3x"})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := s.CreateRun(ctx, pid, KindPlan, 0)
	for range 2 { // asking twice is still yes
		if ok, err := s.RequestCancel(ctx, id); !ok || err != nil {
			t.Fatalf("queued run: %v %v", ok, err)
		}
	}
	if ids, err := s.CancelRequests(ctx); err != nil || len(ids) != 1 || ids[0] != id {
		t.Fatalf("requests %v %v", ids, err)
	}
	if err := s.FinishRun(ctx, id, StatusCancelled, ""); err != nil {
		t.Fatal(err)
	}
	if ids, err := s.CancelRequests(ctx); err != nil || len(ids) != 0 {
		t.Errorf("a finished run's request stays: %v %v", ids, err)
	}
	if ok, err := s.RequestCancel(ctx, id); ok || err != nil {
		t.Errorf("finished run: %v %v", ok, err)
	}
	if ok, err := s.RequestCancel(ctx, id+100); ok || err != nil {
		t.Errorf("no such run: %v %v", ok, err)
	}
}

func TestRunFiles(t *testing.T) {
	s := openShared(t)
	ctx := context.Background()
	pid, _ := s.CreateProject(ctx, Project{Name: "web", GitURL: "https://example.com/r.git", GitRef: "main", Path: ".", Conn3xPath: "conn3x"})
	plain, _ := s.CreateRun(ctx, pid, KindPlan, 0)
	sealed, _ := s.CreateRun(ctx, pid, KindPlan, 0)
	plan := []byte("a plan with the password hunter2 in it")

	if _, err := s.RunFile(ctx, plain, "plan.bin"); !errors.Is(err, ErrNotFound) {
		t.Errorf("no file: %v", err)
	}
	if err := s.SaveRunFile(ctx, plain, "plan.bin", plan); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{1}, 32)
	if err := s.SetKey(key); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveRunFile(ctx, sealed, "plan.bin", plan); err != nil {
		t.Fatal(err)
	}
	var raw []byte
	s.db.QueryRow("SELECT data FROM run_files WHERE run_id = ?", sealed).Scan(&raw)
	if len(raw) == 0 || bytes.Contains(raw, []byte("hunter2")) {
		t.Errorf("with a key, the plan is kept in the clear: %q", raw)
	}
	for _, id := range []int64{plain, sealed} {
		if b, err := s.RunFile(ctx, id, "plan.bin"); err != nil || !bytes.Equal(b, plan) {
			t.Errorf("run %d: %q %v", id, b, err)
		}
	}
	if ok, err := s.HasRunFile(ctx, sealed, "plan.bin"); !ok || err != nil {
		t.Errorf("has: %v %v", ok, err)
	}
	if ok, _ := s.HasRunFile(ctx, sealed, "report.json"); ok {
		t.Error("has a report it never saved")
	}

	// A file sealed for one run doesn't open as another's.
	if _, err := s.db.Exec("INSERT INTO run_files VALUES (?, 'stolen', ?)", plain, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RunFile(ctx, plain, "stolen"); err == nil {
		t.Error("a sealed file moved to another row opens")
	}
	if _, err := s.db.Exec("DELETE FROM run_files WHERE name = 'stolen'"); err != nil {
		t.Fatal(err)
	}

	// Rotating the key re-seals it; without a key it won't open.
	if _, err := s.RotateKey(ctx, bytes.Repeat([]byte{2}, 32)); err != nil {
		t.Fatal(err)
	}
	if b, err := s.RunFile(ctx, sealed, "plan.bin"); err != nil || !bytes.Equal(b, plan) {
		t.Errorf("after rotation: %q %v", b, err)
	}
	s.aead = nil
	if _, err := s.RunFile(ctx, sealed, "plan.bin"); !errors.Is(err, ErrNoKey) {
		t.Errorf("no key: %v", err)
	}

	// Deleting the project deletes its runs' files.
	if err := s.DeleteProject(ctx, pid); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.HasRunFile(ctx, plain, "plan.bin"); ok {
		t.Error("a deleted project's plan stays")
	}
}

func TestSharedKey(t *testing.T) {
	s := openShared(t)
	ctx := context.Background()
	k1, err := s.SharedKey(ctx, "sign-in")
	if err != nil || len(k1) != 32 {
		t.Fatalf("%x %v", k1, err)
	}
	k2, err := s.SharedKey(ctx, "sign-in")
	if err != nil || !bytes.Equal(k1, k2) {
		t.Errorf("asked again: %x %v", k2, err)
	}
	if k3, _ := s.SharedKey(ctx, "other"); bytes.Equal(k1, k3) {
		t.Error("two names share a key")
	}
}
