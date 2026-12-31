// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package run

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/conn3xorg/conn3x-ui/internal/mail"
	"github.com/conn3xorg/conn3x-ui/internal/store"
)

// ParseSchedule reads a drift check schedule: an interval of a minute or
// more, such as 30m or 6h, or five cron fields, minute hour day month
// weekday, in UTC, such as "0 3 * * 1-5". A field is *, a number, a range
// like 1-5, a list of those, and any of them with a step like */15. It
// returns when the check is next due after a time.
func ParseSchedule(s string) (next func(time.Time) time.Time, err error) {
	if d, err := time.ParseDuration(s); err == nil {
		if d < time.Minute {
			return nil, errors.New("a drift check schedule needs a minute or more between checks")
		}
		return func(t time.Time) time.Time { return t.Add(d) }, nil
	}
	fields := strings.Fields(s)
	if len(fields) != 5 {
		return nil, fmt.Errorf("schedule %q isn't an interval such as 6h or five cron fields such as 0 3 * * *", s)
	}
	bounds := [5][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}}
	var sets [5]uint64
	for i, f := range fields {
		for _, part := range strings.Split(f, ",") {
			if sets[i], err = cronPart(sets[i], part, bounds[i][0], bounds[i][1]); err != nil {
				return nil, fmt.Errorf("schedule %q: %v", s, err)
			}
		}
	}
	if sets[4]&(1<<7) != 0 {
		sets[4] |= 1 // 7 is Sunday too
	}
	// As in cron, a day and a weekday both set match either one.
	either := !strings.HasPrefix(fields[2], "*") && !strings.HasPrefix(fields[4], "*")
	match := func(t time.Time) bool {
		day, wday := sets[2]&(1<<t.Day()) != 0, sets[4]&(1<<int(t.Weekday())) != 0
		return sets[0]&(1<<t.Minute()) != 0 && sets[1]&(1<<t.Hour()) != 0 && sets[3]&(1<<int(t.Month())) != 0 &&
			((either && (day || wday)) || (!either && day && wday))
	}
	next = func(after time.Time) time.Time {
		t := after.UTC().Truncate(time.Minute).Add(time.Minute)
		// shortcut: a minute at a time, fine for one schedule per project a
		// minute; skip ahead by day and hour if that ever shows up in a profile.
		for end := t.AddDate(5, 0, 0); t.Before(end); t = t.Add(time.Minute) {
			if match(t) {
				return t
			}
		}
		return time.Time{}
	}
	if next(time.Now()).IsZero() {
		return nil, fmt.Errorf("schedule %q never comes round", s)
	}
	return next, nil
}

// cronPart adds one comma-separated part of a cron field to set.
func cronPart(set uint64, part string, first, last int) (uint64, error) {
	rng, stepText, hasStep := strings.Cut(part, "/")
	lo, hi, step := first, last, 1
	var err error
	if rng != "*" {
		a, b, isRange := strings.Cut(rng, "-")
		if lo, err = strconv.Atoi(a); err != nil {
			return 0, fmt.Errorf("%q isn't a number", a)
		}
		switch {
		case isRange:
			if hi, err = strconv.Atoi(b); err != nil {
				return 0, fmt.Errorf("%q isn't a number", b)
			}
		case !hasStep:
			hi = lo
		}
	}
	if hasStep {
		if step, err = strconv.Atoi(stepText); err != nil || step < 1 {
			return 0, fmt.Errorf("step %q isn't a number above 0", stepText)
		}
	}
	if lo < first || hi > last || lo > hi {
		return 0, fmt.Errorf("%q is outside %d-%d", part, first, last)
	}
	for v := lo; v <= hi; v += step {
		set |= 1 << v
	}
	return set, nil
}

// Schedule queues each project's drift checks as they come due, checking
// once a minute and once at start, until ctx is done. When other instances
// share the database, only the one holding the schedule's lease starts
// them, and Schedule also watches for cancels asked for on the others.
func (r *Runner) Schedule(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	if r.Store.Shared() {
		watched := make(chan struct{})
		go func() { r.watchCancels(ctx); close(watched) }()
		defer func() {
			<-watched
			// So another instance takes over at its next tick, not in minutes.
			r.Store.Release(context.Background(), "schedule", r.instance)
		}()
	}
	for {
		r.Tick(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// Tick queues a drift check of each project whose schedule is due at now
// and whose last check has finished. Once an hour it also removes step
// results older than Retention from the fleet store. When instances share
// the database, only the one holding the schedule's lease does either, and
// it first ends the runs of instances that stopped (Reap).
func (r *Runner) Tick(ctx context.Context, now time.Time) {
	if !r.leader(ctx) {
		return
	}
	if r.Store.Shared() {
		r.Reap(ctx) // before the projects, so a stuck check doesn't hold one back
	}
	if r.Retention > 0 && now.Sub(r.pruned) >= time.Hour {
		r.pruned = now
		if n, err := r.Store.PruneStepResults(ctx, now.Add(-r.Retention).UTC().Format(time.RFC3339)); err != nil {
			r.Log.Printf("fleet store: %v", err)
		} else if n > 0 {
			r.Log.Printf("fleet store: removed %d step results older than %s", n, r.Retention)
		}
	}
	ps, err := r.Store.Projects(ctx)
	if err != nil {
		r.Log.Printf("schedule: %v", err)
		return
	}
	for _, p := range ps {
		if p.Schedule == "" {
			continue
		}
		since := p.UpdatedAt
		last, err := r.Store.LastRun(ctx, p.ID, store.KindDrift)
		if err == nil {
			if !last.Finished() {
				continue
			}
			since = last.CreatedAt
		} else if !errors.Is(err, store.ErrNotFound) {
			r.Log.Printf("schedule: project %d: %v", p.ID, err)
			continue
		}
		t, err := time.Parse(time.RFC3339, since)
		var slot time.Time
		if err == nil {
			var next func(time.Time) time.Time
			if next, err = ParseSchedule(p.Schedule); err == nil {
				slot = next(t)
			}
		}
		if err != nil {
			r.Log.Printf("schedule: project %d: %v", p.ID, err)
			continue
		}
		if !slot.After(now) && splay(p, slot, now) {
			// ErrNotApplicable: another instance just started it.
			if _, err := r.StartDrift(ctx, p, 0); err != nil && !errors.Is(err, store.ErrNotApplicable) {
				r.Log.Printf("schedule: project %d: %v", p.ID, err)
			}
		}
	}
}

// splay says whether a check of p due at slot should start at now. With a
// splay, the delay is derived from the project ID and the current splay
// window's anchor so every instance picks the same time: a leader change
// doesn't shift it, projects on the same schedule still spread out, and
// recovering after downtime spreads missed checks across a fresh window
// instead of starting them all at once.
func splay(p store.Project, slot, now time.Time) bool {
	if p.SplayMinutes <= 0 {
		return true
	}
	return !now.Before(splayStart(p.ID, slot, now, p.SplayMinutes))
}

// splayStart returns the deterministic start time for a project's drift
// check in the splay window containing now, anchored at multiples of
// minutes after slot.
func splayStart(projectID int64, slot, now time.Time, minutes int) time.Time {
	if minutes <= 0 {
		return slot
	}
	window := time.Duration(minutes) * time.Minute
	anchor := slot
	if !now.Before(slot) {
		anchor = slot.Add(time.Duration(now.Sub(slot)/window) * window)
	}
	return anchor.Add(splayDelay(projectID, anchor, minutes))
}

// splayDelay returns a deterministic delay in [0, minutes) for a project's
// scheduled slot.
func splayDelay(projectID int64, slot time.Time, minutes int) time.Duration {
	if minutes <= 0 {
		return 0
	}
	var buf [16]byte
	binary.BigEndian.PutUint64(buf[:8], uint64(projectID))
	binary.BigEndian.PutUint64(buf[8:], uint64(slot.UTC().Unix()))
	h := fnv.New64a()
	h.Write(buf[:])
	return time.Duration(h.Sum64() % uint64(time.Duration(minutes)*time.Minute))
}

// ValidateWebhookURL accepts an http or https URL with a host.
func ValidateWebhookURL(u string) error {
	p, err := url.Parse(u)
	if err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" {
		return errors.New("the webhook needs an http:// or https:// URL")
	}
	return nil
}

// Notification is the JSON a project's webhook gets when a drift check
// finds drift or fails, a scheduled run waits or applies, or a plan or
// apply a person started needs attention. Link is the run's path on the
// UI. Text is a one-line summary, for chat webhooks that read a text field.
type Notification struct {
	Project string   `json:"project"`
	RunID   int64    `json:"run_id"`
	Status  string   `json:"status"`
	Outcome string   `json:"outcome"`
	Link    string   `json:"link"`
	Hosts   []string `json:"hosts"`
	// Limit is the host pattern the run was limited to, if any.
	Limit string    `json:"limit,omitempty"`
	Time  time.Time `json:"time"`
	Text  string    `json:"text"`
	// URL is Link in full, when the UI was started with -public-url.
	URL string `json:"url,omitempty"`
}

var webhookClient = &http.Client{Timeout: 10 * time.Second}

func (r *Runner) hasNotifier(id int64, p store.Project) bool {
	if r.quiet(id) {
		return false
	}
	return p.WebhookURL != "" || (p.NotifyEmail != "" && r.Mailer != nil)
}

// quiet says whether run id's notice is left unsent: once the UI is
// stopping, a run its interrupt ended tells nobody, but one Reap ended is
// told all the same, as nobody else ever will.
func (r *Runner) quiet(id int64) bool {
	if r.ctx == nil || r.ctx.Err() == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.reaping[id]
}

func runHosts(res Result) []string {
	var hosts []string
	for _, h := range res.Hosts {
		if h.Name != "" {
			hosts = append(hosts, h.Name)
		}
	}
	if hosts == nil {
		return []string{}
	}
	return hosts
}

func (r *Runner) eventHosts(ctx context.Context, id int64) []string {
	lines, _, err := r.Store.Events(ctx, id)
	if err != nil {
		return []string{}
	}
	return runHosts(Group(lines))
}

func (r *Runner) sendNotification(p store.Project, id int64, status, outcome, limit string, hosts []string, text string) {
	if hosts == nil {
		hosts = []string{}
	}
	n := Notification{Project: p.Name, RunID: id, Status: status, Outcome: outcome, Link: fmt.Sprintf("/runs/%d", id), Hosts: hosts, Limit: limit, Time: time.Now().UTC(), Text: text}
	r.withURL(&n)
	r.deliver(p, n)
}

// notify posts a finished drift check to p's webhook when it found drift
// or failed. A webhook that fails is logged, without its URL, and the run
// stands as it ended.
func (r *Runner) notify(id int64, p store.Project) {
	if !r.hasNotifier(id, p) {
		return
	}
	bg := context.Background()
	rn, err := r.Store.Run(bg, id)
	if err != nil || (rn.Status != store.StatusFailed && rn.Outcome != store.OutcomeDrift) {
		return
	}
	lines, _, err := r.Store.Events(bg, id)
	if err != nil {
		r.Log.Printf("run %d: webhook: %v", id, err)
		return
	}
	hosts := Group(lines).DriftedHosts()
	var text string
	if rn.Status == store.StatusFailed {
		text = fmt.Sprintf("Conn3x: the drift check of %s failed (run %d)", p.Name, id)
	} else {
		text = fmt.Sprintf("Conn3x: %s drifted on %s (run %d)", p.Name, strings.Join(hosts, ", "), id)
	}
	r.sendNotification(p, id, rn.Status, rn.Outcome, rn.Limit, hosts, text)
}

// notifyPlan posts a finished plan to p's webhook and email when it has
// changes waiting for approval, or when it failed. A plan with no
// changes, or one that was cancelled, sends nothing.
func (r *Runner) notifyPlan(id int64, p store.Project) {
	if !r.hasNotifier(id, p) {
		return
	}
	bg := context.Background()
	rn, err := r.Store.Run(bg, id)
	if err != nil {
		return
	}
	switch rn.Status {
	case store.StatusFailed:
		hosts := r.eventHosts(bg, id)
		text := fmt.Sprintf("Conn3x: plan of %s failed (run %d)", p.Name, id)
		if rn.CreatedByName.String != "" {
			text = fmt.Sprintf("Conn3x: %s's plan of %s failed (run %d)", rn.CreatedByName.String, p.Name, id)
		}
		r.sendNotification(p, id, store.StatusFailed, "", rn.Limit, hosts, text)
	case store.StatusSucceeded:
		lines, _, err := r.Store.Events(bg, id)
		if err != nil {
			r.Log.Printf("run %d: webhook: %v", id, err)
			return
		}
		res := Group(lines)
		if !res.HasChanges() {
			return
		}
		text := fmt.Sprintf("Conn3x: %s has a plan waiting for approval (run %d)", p.Name, id)
		if rn.CreatedByName.String != "" {
			text = fmt.Sprintf("Conn3x: %s has a plan by %s waiting for approval (run %d)", p.Name, rn.CreatedByName.String, id)
		}
		r.sendNotification(p, id, store.StatusSucceeded, "waiting", rn.Limit, runHosts(res), text)
	}
}

// notifyApply posts a finished apply to p's webhook and email when it
// failed. A successful or cancelled apply sends nothing.
func (r *Runner) notifyApply(id int64, p store.Project) {
	if !r.hasNotifier(id, p) {
		return
	}
	bg := context.Background()
	rn, err := r.Store.Run(bg, id)
	if err != nil || rn.Status != store.StatusFailed {
		return
	}
	hosts := r.eventHosts(bg, id)
	who := cmp.Or(rn.ApprovedByName.String, rn.CreatedByName.String)
	text := fmt.Sprintf("Conn3x: apply to %s failed (run %d)", p.Name, id)
	if who != "" {
		text = fmt.Sprintf("Conn3x: %s's apply to %s failed (run %d)", who, p.Name, id)
	}
	r.sendNotification(p, id, store.StatusFailed, "", rn.Limit, hosts, text)
}

// deliver sends n to p's webhook and to its email addresses, whichever it
// has. A failure is logged, never with the webhook's URL, and the run
// stands as it ended.
func (r *Runner) deliver(p store.Project, n Notification) {
	if r.quiet(n.RunID) {
		return
	}
	if p.WebhookURL != "" {
		if err := postWebhook(p.WebhookURL, n); err != nil {
			r.Log.Printf("run %d: webhook: %v", n.RunID, err)
		}
	}
	if p.NotifyEmail == "" || r.Mailer == nil {
		return
	}
	to, err := mail.ParseAddresses(p.NotifyEmail)
	if err == nil {
		body := n.Text + "\n"
		if n.Limit != "" {
			body += "\nLimit: " + n.Limit + "\n"
		}
		if len(n.Hosts) > 0 {
			body += "\nHosts: " + strings.Join(n.Hosts, ", ") + "\n"
		}
		body += "\nRun " + strconv.FormatInt(n.RunID, 10) + ": " + cmp.Or(n.URL, n.Link) + "\n"
		err = r.Mailer.Send(to, n.Text, body)
	}
	if err != nil {
		r.Log.Printf("run %d: email: %v", n.RunID, err)
	}
}

// withURL fills in n's full link, and ends its text with it, when the UI
// knows its own address.
func (r *Runner) withURL(n *Notification) {
	if r.PublicURL == "" {
		return
	}
	n.URL = strings.TrimRight(r.PublicURL, "/") + n.Link
	n.Text += ": " + n.URL
}

// postWebhook posts n as JSON to u. Its error never holds u, which may
// carry a token.
func postWebhook(u string, n Notification) error {
	body, _ := json.Marshal(n)
	resp, err := webhookClient.Post(u, "application/json", bytes.NewReader(body))
	if err != nil {
		if ue, ok := err.(*url.Error); ok {
			return ue.Err
		}
		return errors.New("the request failed")
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("the webhook answered %s", resp.Status)
	}
	return nil
}
