// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package store

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"
)

// copyTables are the SQLite store's tables that CopyFrom copies, parents
// before the rows that point at them. run_counts isn't one: the trigger
// on runs fills it as the runs go in. Add a table here with its migration.
var copyTables = []string{"users", "sessions", "projects", "event_rules", "event_deliveries", "runs", "run_events",
	"run_hosts", "credentials", "roles", "audit", "step_results", "host_facts", "api_tokens"}

// copyDerived are SQLite tables CopyFrom leaves out, as PostgreSQL makes
// them from the rest.
var copyDerived = map[string]bool{"run_counts": true}

// copyFiles are the files a run may have kept in -data on SQLite, which a
// PostgreSQL store keeps in run_files.
var copyFiles = []string{"plan.bin", "report.json"}

// CopyCount is how many rows a table has in the SQLite store and, after
// CopyFrom, in PostgreSQL.
type CopyCount struct {
	Table    string
	From, To int64
}

// CopyFrom copies src, a SQLite store, into s, an empty PostgreSQL one,
// in one transaction: every table but the derived ones, with the same IDs,
// so credentials and event rule secrets open with the same key. readFile
// returns run runID's file name from -data, or fs.ErrNotExist; each one
// goes in run_files, sealed with s's key when it has one. It returns each
// table's rows on both sides, and fails, changing nothing, when they
// differ. Without commit it rolls back, for a dry run. The audit log's
// triggers refuse only UPDATE, DELETE and TRUNCATE, so its rows go in as
// any others do and the triggers stay as they are.
func (s *Store) CopyFrom(ctx context.Context, src *Store, readFile func(runID int64, name string) ([]byte, error), commit bool) ([]CopyCount, error) {
	if !s.db.pg || src.db.pg {
		return nil, errors.New("the copy goes from a SQLite store to a PostgreSQL one")
	}
	// One read transaction, so the copy is of one moment of src.
	stx, err := src.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer stx.Rollback()
	if err := knowsTables(ctx, stx); err != nil {
		return nil, err
	}
	ptx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer ptx.Rollback()
	for _, t := range append(slices.Clone(copyTables), "run_files", "shared_keys") {
		var some bool
		if err := ptx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM "+t+")").Scan(&some); err != nil {
			return nil, err
		}
		if some {
			return nil, fmt.Errorf("the PostgreSQL database isn't empty: %s has rows. Copy into a new database, and don't start the UI on it first", t)
		}
	}
	for _, t := range copyTables {
		if err := copyTable(ctx, stx, ptx, t); err != nil {
			return nil, fmt.Errorf("%s: %w", t, err)
		}
	}
	files, err := s.copyRunFiles(ctx, stx, ptx, readFile)
	if err != nil {
		return nil, err
	}
	// New rows carry on after the copied IDs.
	for _, t := range []string{"users", "projects", "event_rules", "runs", "audit", "step_results", "api_tokens"} {
		if _, err := ptx.Tx.ExecContext(ctx, "SELECT setval(pg_get_serial_sequence('"+t+"', 'id'), COALESCE(MAX(id), 0) + 1, false) FROM "+t); err != nil {
			return nil, err
		}
	}
	var counts []CopyCount
	// SQLite's run_counts keeps a row that's down to no runs; the rebuilt
	// one never had it.
	for _, t := range append(slices.Clone(copyTables), "run_counts WHERE runs > 0") {
		c := CopyCount{Table: strings.Fields(t)[0]}
		if err := stx.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+t).Scan(&c.From); err != nil {
			return nil, err
		}
		if err := ptx.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+t).Scan(&c.To); err != nil {
			return nil, err
		}
		counts = append(counts, c)
	}
	c := CopyCount{Table: "run_files", From: files}
	if err := ptx.QueryRowContext(ctx, "SELECT COUNT(*) FROM run_files").Scan(&c.To); err != nil {
		return nil, err
	}
	counts = append(counts, c)
	for _, c := range counts {
		if c.From != c.To {
			return counts, fmt.Errorf("%s has %d rows in SQLite but %d in PostgreSQL, so nothing was copied", c.Table, c.From, c.To)
		}
	}
	if _, err := ptx.ExecContext(ctx, auditInsert, now(), 0, "", 0, "", "store copied from SQLite",
		fmt.Sprintf("%d runs, %d audit entries, %d saved plans or reports", counts[slices.Index(copyTables, "runs")].To, counts[slices.Index(copyTables, "audit")].To, files)); err != nil {
		return nil, err
	}
	if !commit {
		return counts, nil
	}
	return counts, ptx.Commit()
}

// knowsTables fails when the SQLite store has a table that CopyFrom
// neither copies nor leaves out on purpose, so a new one isn't lost.
func knowsTables(ctx context.Context, stx *tx) error {
	rows, err := stx.QueryContext(ctx, "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		if !copyDerived[name] && slices.Index(copyTables, name) < 0 {
			return fmt.Errorf("the SQLite store has a table, %s, that the copy doesn't know", name)
		}
	}
	return rows.Err()
}

// copyRows is how many rows go in one INSERT, within PostgreSQL's 65,535
// parameters for the widest table.
const copyRows = 500

// copyTable copies table t's rows, by rowid so a run comes after the plan
// it applies. pgx takes a string for a BYTEA column and bytes for a TEXT
// one, which SQLite can hand back as it keeps whatever it's given.
func copyTable(ctx context.Context, stx, ptx *tx, t string) error {
	rows, err := stx.QueryContext(ctx, "SELECT * FROM "+t+" ORDER BY rowid")
	if err != nil {
		return err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return err
	}
	var args []any
	flush := func() error {
		if len(args) == 0 {
			return nil
		}
		var b strings.Builder
		b.WriteString("INSERT INTO " + t + " (" + strings.Join(cols, ", ") + ") VALUES ")
		for i := range args {
			switch {
			case i%len(cols) == 0 && i > 0:
				b.WriteString("), (")
			case i == 0:
				b.WriteString("(")
			default:
				b.WriteString(", ")
			}
			b.WriteString("$" + strconv.Itoa(i+1))
		}
		b.WriteString(")")
		// The raw Tx: the SQL is PostgreSQL's already.
		_, err := ptx.Tx.ExecContext(ctx, b.String(), args...)
		args = args[:0]
		return err
	}
	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return err
		}
		args = append(args, vals...)
		if len(args) >= copyRows*len(cols) {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return flush()
}

// copyRunFiles puts each copied run's files from -data in run_files,
// sealed with s's key when it has one, and returns how many.
func (s *Store) copyRunFiles(ctx context.Context, stx, ptx *tx, readFile func(int64, string) ([]byte, error)) (int64, error) {
	rows, err := stx.QueryContext(ctx, "SELECT id FROM runs ORDER BY id")
	if err != nil {
		return 0, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	var n int64
	for _, id := range ids {
		for _, name := range copyFiles {
			b, err := readFile(id, name)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return n, fmt.Errorf("run %d's %s: %w", id, name, err)
			}
			if _, err := ptx.ExecContext(ctx, "INSERT INTO run_files VALUES (?, ?, ?)", id, name, sealFile(s.aead, id, name, b)); err != nil {
				return n, err
			}
			n++
		}
	}
	return n, nil
}
