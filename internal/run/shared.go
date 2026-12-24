// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package run

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/conn3xorg/conn3x-ui/internal/store"
)

// When several instances share a PostgreSQL database (conn3xorg/conn3x#1769),
// a lease on each project keeps two of them from running it at once, a
// lease on the schedule lets one of them start scheduled checks, and
// cancel requests in the database reach whichever instance has the run.
// On SQLite the store hands out every lease at once, and none of this
// waits or polls.

// The leases' lengths, and how often a waiting run or a cancel watch
// looks again. Tests shorten them.
var (
	runLease      = 2 * time.Minute
	scheduleLease = 3 * time.Minute // longer than a Tick's minute
	leaseWait     = 2 * time.Second
	cancelPoll    = 2 * time.Second
)

// ErrLostLease is why a run's context ended when its project's lease
// couldn't be renewed, so another instance may have taken it.
var ErrLostLease = errors.New("this instance couldn't renew its lease on the project, so another may run it: stopped")

// ErrInstanceStopped is the error of a run that Reap ended.
var ErrInstanceStopped = errors.New("the instance running this stopped before it finished")

func projectLease(projectID int64) string { return fmt.Sprintf("project %d", projectID) }

// beat keeps this instance's own lease, "instance" and its name, while
// r.ctx lasts, so the others know its runs, queued ones included, have
// somebody running them. It takes it before it returns, before any run,
// trying three times, and fails if it can't.
func (r *Runner) beat() error {
	if !r.Store.Shared() {
		return nil
	}
	name, lease := "instance "+r.instance, runLease
	renew := func() error {
		ctx, cancel := context.WithTimeout(r.ctx, lease/12)
		defer cancel()
		ok, err := r.Store.Lease(ctx, name, r.instance, lease)
		if err == nil && !ok {
			err = errors.New("another instance has its name")
		}
		return err
	}
	err := renew()
	for try := 1; err != nil && try < 3 && r.ctx.Err() == nil; try++ {
		time.Sleep(leaseWait)
		err = renew()
	}
	if err != nil {
		return fmt.Errorf("this instance's lease: %w", err)
	}
	go func() {
		t := time.NewTicker(lease / 8)
		defer t.Stop()
		for {
			select {
			case <-r.ctx.Done():
				return
			case <-t.C:
				if err := renew(); err != nil && r.ctx.Err() == nil {
					r.Log.Printf("instance lease: %v", err)
				}
			}
		}
	}()
	return nil
}

// Leave gives up this instance's lease, once its runs have finished.
func (r *Runner) Leave() {
	if r.Store.Shared() {
		if err := r.Store.Release(context.Background(), "instance "+r.instance, r.instance); err != nil {
			r.Log.Printf("instance lease: %v", err)
		}
	}
}

// Reap fails the queued and running runs whose instance stopped, by a
// crash, kill -9 or the host going, with ErrInstanceStopped as their last
// line, so their project's schedule goes on. On PostgreSQL the instance
// holding the schedule's lease does it each Tick: a run is ended once
// neither its instance's lease nor its project's is held by that
// instance, at most runLease after the instance stopped. On SQLite, call
// it once at start, before any run: every unfinished run is then one the
// last start left behind.
//
// Each run it ends gets what a run that failed on its own does: its hosts
// saved and its project's webhook and email told. Only the instance whose
// EndOrphans ended a run sees it in the list, and a run's own instance
// tells nobody once FinishRun finds it already ended, so it's told once.
func (r *Runner) Reap(ctx context.Context) {
	msg := ErrInstanceStopped.Error()
	ended, err := r.Store.EndOrphans(ctx, 0, store.StatusFailed, msg, noteLine("Error: "+msg))
	if err != nil && ctx.Err() == nil {
		r.Log.Printf("ending runs whose instance stopped: %v", err)
	}
	if len(ended) > 0 {
		r.Log.Printf("failed runs %v: %s", ended, msg)
	}
	for _, id := range ended {
		r.wg.Go(func() { r.reaped(id) }) // a slow webhook mustn't hold up the schedule
	}
}

// reaped saves the hosts of run id, which Reap ended, and tells its
// project as the run's own instance would have.
func (r *Runner) reaped(id int64) {
	r.mu.Lock()
	r.reaping[id] = true
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.reaping, id)
		r.mu.Unlock()
	}()
	bg := context.Background()
	rn, err := r.Store.Run(bg, id)
	if err != nil {
		r.Log.Printf("run %d: %v", id, err)
		return
	}
	p, err := r.Store.Project(bg, rn.ProjectID)
	if err != nil {
		r.Log.Printf("run %d: %v", id, err)
		return
	}
	if err := r.saveHosts(bg, id, p.ID); err != nil {
		r.Log.Printf("run %d: %v", id, err)
	}
	switch rn.Kind {
	case store.KindPlan:
		r.notifyPlan(id, p)
	case store.KindApply:
		r.notifyApply(id, p)
	default:
		r.notify(id, p)
	}
}

// hold waits for project projectID's lease, which keeps any other instance
// from running it, then keeps it renewed until release. A lease that can't
// be renewed in time cancels run id with ErrLostLease. Cancelling ctx while
// it waits is its error.
func (r *Runner) hold(ctx context.Context, id, projectID int64, cancel context.CancelCauseFunc) (release func(), err error) {
	if !r.Store.Shared() {
		return func() {}, nil
	}
	name := projectLease(projectID)
	var since time.Time
	for waited := false; ; waited = true {
		since = time.Now()
		ok, err := r.Store.Lease(ctx, name, r.instance, runLease)
		if ok {
			break
		}
		if err != nil && ctx.Err() == nil {
			r.Log.Printf("run %d: lease: %v", id, err)
		}
		if !waited {
			r.note(id, "Waiting for another instance's run of this project to finish")
		}
		select {
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		case <-time.After(leaseWait):
		}
	}
	stop := r.keep(id, since, func(ctx context.Context) (bool, error) {
		return r.Store.Lease(ctx, name, r.instance, runLease)
	}, cancel)
	return func() {
		stop()
		if err := r.Store.Release(context.Background(), name, r.instance); err != nil {
			r.Log.Printf("run %d: lease: %v", id, err)
		}
	}, nil
}

// keep renews a run's lease with renew every runLease/8, each try given
// runLease/12, until stop. since is when the last renewal that worked
// began; the database set the lease to end no earlier than runLease after
// it. A lease taken from it, or none renewed within runLease/2 of since,
// cancels the run with ErrLostLease. That deadline is a timer of its own,
// so a renewal stuck on the database can't hold it back, and it leaves
// conn3x half the lease, more than its 30 s to stop after the interrupt,
// before another instance could start the project.
func (r *Runner) keep(id int64, since time.Time, renew func(context.Context) (bool, error), cancel context.CancelCauseFunc) (stop func()) {
	type result struct {
		began time.Time
		ok    bool
		err   error
	}
	lease := runLease
	quit, done := make(chan struct{}), make(chan struct{})
	lose := func(why string) {
		cancel(ErrLostLease)
		r.Log.Printf("run %d: lease: %s", id, why)
		r.note(id, upperFirst(ErrLostLease.Error()))
	}
	go func() {
		defer close(done)
		deadline := time.NewTimer(lease/2 - time.Since(since))
		defer deadline.Stop()
		tick := time.NewTicker(lease / 8)
		defer tick.Stop()
		results := make(chan result, 1)
		busy := false
		for {
			select {
			case <-quit:
				return
			case <-deadline.C:
				lose("not renewed in time")
				return
			case <-tick.C:
				if busy {
					continue // the last try hasn't come back yet
				}
				busy = true
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), lease/12)
					defer cancel()
					began := time.Now()
					ok, err := renew(ctx)
					results <- result{began, ok, err}
				}()
			case res := <-results:
				busy = false
				switch {
				case res.ok:
					if !deadline.Stop() {
						select {
						case <-deadline.C:
						default:
						}
					}
					deadline.Reset(lease/2 - time.Since(res.began))
				case res.err == nil:
					lose("another instance has it")
					return
				default:
					r.Log.Printf("run %d: lease: %v", id, res.err)
				}
			}
		}
	}()
	return func() {
		close(quit)
		<-done
	}
}

// leader says whether this instance starts scheduled checks now, taking or
// renewing the schedule's lease.
func (r *Runner) leader(ctx context.Context) bool {
	ok, err := r.Store.Lease(ctx, "schedule", r.instance, scheduleLease)
	if err != nil {
		r.Log.Printf("schedule: lease: %v", err)
	}
	return ok
}

// watchCancels cancels this instance's runs that somebody asked to cancel
// on another, until ctx is done.
func (r *Runner) watchCancels(ctx context.Context) {
	t := time.NewTicker(cancelPoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		r.mu.Lock()
		n := len(r.active)
		r.mu.Unlock()
		if n == 0 {
			continue
		}
		reqs, err := r.Store.CancelRequests(ctx)
		if err != nil {
			if ctx.Err() == nil {
				r.Log.Printf("cancel: %v", err)
			}
			continue
		}
		mine := map[int64]*control{}
		r.mu.Lock()
		for id := range reqs {
			if c := r.active[id]; c != nil {
				mine[id] = c
			}
		}
		r.mu.Unlock()
		for id, c := range mine {
			r.interrupt(id, c, reqs[id])
		}
	}
}
