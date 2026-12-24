// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package store

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// What lets several instances share one PostgreSQL database
// (conn3xorg/conn3x#1769): leases, so one schedule and one run per project
// go at a time across them; cancel requests, so any instance can stop a
// run another is running; run files, so an apply finds its plan wherever
// it was made; and shared keys, so a sign-in can finish on another
// instance. On SQLite, one instance has the file to itself, so none of it
// is needed and these do nothing, or aren't called.

// Shared says whether other instances can use the database at once, as
// they can PostgreSQL's.
func (s *Store) Shared() bool { return s.db.pg }

// Lease takes the lease called name for holder until ttl from now, or
// renews it if holder has it, and says whether holder has it now. Another
// holder's lease can be taken once it has expired. The database's clock
// decides, so the instances' clocks needn't agree. On SQLite it's always
// holder's.
func (s *Store) Lease(ctx context.Context, name, holder string, ttl time.Duration) (bool, error) {
	if !s.db.pg {
		return true, nil
	}
	var got string
	err := s.db.QueryRowContext(ctx, "INSERT INTO leases VALUES (?, ?, clock_timestamp() + CAST(? AS BIGINT) * interval '1 millisecond') "+
		"ON CONFLICT (name) DO UPDATE SET holder = excluded.holder, expires_at = excluded.expires_at "+
		"WHERE leases.holder = excluded.holder OR leases.expires_at < clock_timestamp() RETURNING holder",
		name, holder, ttl.Milliseconds()).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// Release gives up holder's lease called name, if it has it.
func (s *Store) Release(ctx context.Context, name, holder string) error {
	if !s.db.pg {
		return nil
	}
	_, err := s.db.ExecContext(ctx, "DELETE FROM leases WHERE name = ? AND holder = ?", name, holder)
	return err
}

// RequestCancel asks whichever instance has run id to cancel it, and says
// whether the run was queued or running, so there was something to cancel.
// now asks it to stop now as well; a later request without now doesn't
// take that back. The instance hears of it through CancelRequests.
func (s *Store) RequestCancel(ctx context.Context, id int64, now bool) (bool, error) {
	res, err := s.db.ExecContext(ctx, "INSERT INTO run_cancels SELECT id, ? FROM runs WHERE id = ? AND status IN (?, ?) "+
		"ON CONFLICT (run_id) DO UPDATE SET stop_now = GREATEST(run_cancels.stop_now, excluded.stop_now)", now, id, StatusQueued, StatusRunning)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// CancelRequests returns the runs somebody has asked to cancel and that
// haven't finished, each with whether they asked to stop it now.
func (s *Store) CancelRequests(ctx context.Context) (map[int64]bool, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT run_id, stop_now FROM run_cancels")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	reqs := map[int64]bool{}
	for rows.Next() {
		var id int64
		var now bool
		if err := rows.Scan(&id, &now); err != nil {
			return nil, err
		}
		reqs[id] = now
	}
	return reqs, rows.Err()
}

// CancelRequested says whether somebody asked to cancel run id, and to
// stop it now, and it hasn't finished.
func (s *Store) CancelRequested(ctx context.Context, id int64) (cancel, now bool, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT stop_now FROM run_cancels WHERE run_id = ?", id).Scan(&now)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	}
	return err == nil, now, err
}

// orphan is a queued or running run whose instance stopped. On
// PostgreSQL, that's one with neither its instance's lease nor its
// project's lease held by that instance. A run with no instance, made by
// a release before runs had one, or with lostInstance, left unfinished
// when the migration ran, may be an older instance's that's still going,
// so any live lease on its project covers it. On SQLite it's every queued
// or running run, as only a stopped instance could have left one.
func (s *Store) orphan() string {
	if !s.db.pg {
		return "status IN ('queued', 'running')"
	}
	return `status IN ('queued', 'running') AND NOT EXISTS (SELECT 1 FROM leases l
		WHERE l.expires_at > clock_timestamp() AND (
			(l.holder = runs.instance AND l.name IN ('instance ' || runs.instance, 'project ' || runs.project_id))
			OR (runs.instance IN ('', '` + lostInstance + `') AND l.name = 'project ' || runs.project_id)))`
}

// EndOrphans ends the queued and running runs that no instance is running
// any more with status and errMsg, adding line as each one's last, and
// returns them. With id, it looks only at that run. On SQLite, call it
// only before any run starts. On PostgreSQL it also removes the leases of
// instances that have stopped.
//
// Each run is checked again as it's ended, in a statement of its own, so
// a lease taken after the first look counts. A run that started since
// then has another status and is left alone, and one that takes its
// lease after it's ended finds StartRun refuse it.
func (s *Store) EndOrphans(ctx context.Context, id int64, status, errMsg string, line []byte) ([]int64, error) {
	q := "SELECT id, status FROM runs WHERE " + s.orphan()
	args := []any{}
	if id != 0 {
		q += " AND id = ?"
		args = append(args, id)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	type run struct {
		id     int64
		status string
	}
	var found []run
	for rows.Next() {
		var r run
		if err := rows.Scan(&r.id, &r.status); err != nil {
			rows.Close()
			return nil, err
		}
		found = append(found, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var ended []int64
	for _, r := range found {
		ok, err := s.endOrphan(ctx, r.id, r.status, status, errMsg, line)
		if err != nil {
			return ended, err
		}
		if ok {
			ended = append(ended, r.id)
		}
	}
	if s.db.pg && id == 0 {
		// One row per start otherwise; a stopped instance's runs were just
		// ended, so its expired lease says nothing more.
		if _, err := s.db.ExecContext(ctx, "DELETE FROM leases WHERE name LIKE 'instance %' AND expires_at < clock_timestamp()"); err != nil {
			return ended, err
		}
	}
	return ended, nil
}

// endOrphan ends run id, if it's still an orphan with status was, and
// adds line, in one transaction, so the output page sees the line by the
// time it sees the run finished.
func (s *Store) endOrphan(ctx context.Context, id int64, was, status, errMsg string, line []byte) (bool, error) {
	// As AppendEvent, so this process's lines and the last one don't pick
	// the same seq; before the transaction, as SQLite has one connection.
	s.appendMu.Lock()
	defer s.appendMu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, "UPDATE runs SET status=?, error=?, finished_at=? WHERE id=? AND status=? AND "+s.orphan(),
		status, errMsg, now(), id, was)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, err
	}
	// A stalled instance may still be writing the run's lines: a seq it
	// took first is skipped, and the next statement sees it.
	for try := 0; ; try++ {
		res, err := tx.ExecContext(ctx, "INSERT INTO run_events (run_id, seq, line) VALUES (?, (SELECT COALESCE(MAX(seq), 0) + 1 FROM run_events WHERE run_id = ?), ?) ON CONFLICT (run_id, seq) DO NOTHING",
			id, id, line)
		if err != nil {
			return false, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return false, err
		}
		if n == 1 {
			break
		}
		if try == 9 {
			return false, fmt.Errorf("run %d: its last line kept losing its place to new ones", id)
		}
	}
	if s.db.pg {
		if _, err := tx.ExecContext(ctx, "DELETE FROM run_cancels WHERE run_id=?", id); err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}

// EventsAfter returns a run's raw lines after seq after, in order. The
// first has seq after+1, as seqs have no gaps.
func (s *Store) EventsAfter(ctx context.Context, runID, after int64) ([][]byte, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT line FROM run_events WHERE run_id = ? AND seq > ? ORDER BY seq", runID, after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var line []byte
		if err := rows.Scan(&line); err != nil {
			return nil, err
		}
		out = append(out, line)
	}
	return out, rows.Err()
}

// A run file's first byte says whether the rest is sealed with the
// credentials key. A plan holds what the state holds, secrets included, so
// it's sealed whenever there's a key, and with a key only a sealed one
// opens: a plain one could have been written by anyone who can write to
// the database. rotate-key seals the plain ones.
const (
	filePlain  = 0
	fileSealed = 1
)

// errPlainFile is a plain run file read while there's a key.
var errPlainFile = errors.New("it was saved without the credentials key, so it's refused now there is one: plan again, or run rotate-key to seal it")

func fileAD(runID int64, name string) []byte { return fmt.Appendf(nil, "run file %d/%s", runID, name) }

func sealFile(aead cipher.AEAD, runID int64, name string, data []byte) []byte {
	if aead == nil {
		return append([]byte{filePlain}, data...)
	}
	nonce := make([]byte, aead.NonceSize())
	rand.Read(nonce)
	return aead.Seal(append([]byte{fileSealed}, nonce...), nonce, data, fileAD(runID, name))
}

// openFile opens a run file with aead. A plain one opens only without a
// key, or with plainOK.
func openFile(aead cipher.AEAD, runID int64, name string, b []byte, plainOK bool) ([]byte, error) {
	switch {
	case len(b) > 0 && b[0] == filePlain && (aead == nil || plainOK):
		return b[1:], nil
	case len(b) > 0 && b[0] == filePlain:
		return nil, errPlainFile
	case len(b) == 0 || b[0] != fileSealed:
		return nil, errors.New("damaged")
	case aead == nil:
		return nil, ErrNoKey
	case len(b) < 1+aead.NonceSize():
		return nil, errors.New("damaged")
	}
	n := 1 + aead.NonceSize()
	plain, err := aead.Open(nil, b[1:n], b[n:], fileAD(runID, name))
	if err != nil {
		return nil, errors.New("the credentials key " + errWrongKey)
	}
	return plain, nil
}

// SaveRunFile keeps a file a run made, such as its saved plan, in the
// database, sealed when there's a credentials key.
func (s *Store) SaveRunFile(ctx context.Context, runID int64, name string, data []byte) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO run_files VALUES (?, ?, ?) ON CONFLICT (run_id, name) DO UPDATE SET data = excluded.data",
		runID, name, sealFile(s.aead, runID, name, data))
	return err
}

// RunFile returns a file SaveRunFile kept, or ErrNotFound.
func (s *Store) RunFile(ctx context.Context, runID int64, name string) ([]byte, error) {
	var b []byte
	err := s.db.QueryRowContext(ctx, "SELECT data FROM run_files WHERE run_id = ? AND name = ?", runID, name).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return openFile(s.aead, runID, name, b, false)
}

// HasRunFile says whether SaveRunFile kept run runID's file name.
func (s *Store) HasRunFile(ctx context.Context, runID int64, name string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM run_files WHERE run_id = ? AND name = ?", runID, name).Scan(&n)
	return n > 0, err
}

// resealFiles seals every run file under next, inside RotateKey's
// transaction: the sealed ones opened with old, the plain ones as they
// are. One that won't open, damaged or sealed under some other key, is
// removed rather than failing the rotation, since a plan can be made
// again; it returns how many were. Only PostgreSQL keeps run files.
func resealFiles(ctx context.Context, tx *tx, old, next cipher.AEAD) (removed int, err error) {
	type key struct {
		runID int64
		name  string
	}
	var all []key
	rows, err := tx.QueryContext(ctx, "SELECT run_id, name FROM run_files")
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var k key
		if err := rows.Scan(&k.runID, &k.name); err != nil {
			rows.Close()
			return 0, err
		}
		all = append(all, k)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	// One at a time, as a plan can be tens of megabytes.
	for _, k := range all {
		var b []byte
		if err := tx.QueryRowContext(ctx, "SELECT data FROM run_files WHERE run_id = ? AND name = ?", k.runID, k.name).Scan(&b); err != nil {
			return removed, err
		}
		plain, err := openFile(old, k.runID, k.name, b, true)
		if err != nil {
			removed++
			_, err = tx.ExecContext(ctx, "DELETE FROM run_files WHERE run_id = ? AND name = ?", k.runID, k.name)
		} else {
			_, err = tx.ExecContext(ctx, "UPDATE run_files SET data = ? WHERE run_id = ? AND name = ?", sealFile(next, k.runID, k.name, plain), k.runID, k.name)
		}
		if err != nil {
			return removed, err
		}
	}
	return removed, nil
}

// SharedKey returns the random 32-byte key called name that every
// instance on the database shares, making it the first time it's asked
// for.
func (s *Store) SharedKey(ctx context.Context, name string) ([]byte, error) {
	key := make([]byte, 32)
	rand.Read(key)
	if _, err := s.db.ExecContext(ctx, "INSERT INTO shared_keys VALUES (?, ?) ON CONFLICT (name) DO NOTHING", name, key); err != nil {
		return nil, err
	}
	err := s.db.QueryRowContext(ctx, "SELECT value FROM shared_keys WHERE name = ?", name).Scan(&key)
	return key, err
}
