// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package run

import (
	"context"
	"errors"
	"fmt"
	"time"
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

func projectLease(projectID int64) string { return fmt.Sprintf("project %d", projectID) }

// hold waits for project projectID's lease, which keeps any other instance
// from running it, then keeps it renewed until release. A lease that can't
// be renewed in time cancels run id with ErrLostLease. Cancelling ctx while
// it waits is its error.
func (r *Runner) hold(ctx context.Context, id, projectID int64, cancel context.CancelCauseFunc) (release func(), err error) {
	if !r.Store.Shared() {
		return func() {}, nil
	}
	name := projectLease(projectID)
	for waited := false; ; waited = true {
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
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(runLease / 4)
		defer t.Stop()
		renewed := time.Now()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
			}
			ok, err := r.Store.Lease(context.Background(), name, r.instance, runLease)
			if ok {
				renewed = time.Now()
				continue
			}
			if err != nil {
				r.Log.Printf("run %d: lease: %v", id, err)
			}
			// Taken, or not renewed for most of its length: stop before
			// another instance can start.
			if err == nil || time.Since(renewed) > runLease*3/4 {
				r.note(id, upperFirst(ErrLostLease.Error()))
				cancel(ErrLostLease)
				return
			}
		}
	}()
	return func() {
		close(stop)
		<-done
		if err := r.Store.Release(context.Background(), name, r.instance); err != nil {
			r.Log.Printf("run %d: lease: %v", id, err)
		}
	}, nil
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
		n := len(r.cancels)
		r.mu.Unlock()
		if n == 0 {
			continue
		}
		ids, err := r.Store.CancelRequests(ctx)
		if err != nil {
			if ctx.Err() == nil {
				r.Log.Printf("cancel: %v", err)
			}
			continue
		}
		r.mu.Lock()
		for _, id := range ids {
			if cancel := r.cancels[id]; cancel != nil {
				cancel(ErrCancelled)
			}
		}
		r.mu.Unlock()
	}
}
