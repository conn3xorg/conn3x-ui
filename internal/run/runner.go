// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package run fetches a project's repo and drives conn3x through it,
// recording the -json stream and handing it to anyone watching.
package run

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	conn3xexec "github.com/conn3xorg/conn3x-exec"

	"github.com/conn3xorg/conn3x-ui/internal/sandbox"
	"github.com/conn3xorg/conn3x-ui/internal/store"
)

// Line is one stored stream line, or Done when the run has finished.
type Line struct {
	Seq  int64
	Data []byte
	Done bool
}

// Runner runs plans, applies and drift checks. One at a time per project;
// the rest queue.
type Runner struct {
	Store   *store.Store
	DataDir string
	// Git is the git binary. Empty means "git" on PATH.
	Git string
	// Sandbox runs conn3x with only its run's checkout and credentials,
	// not the UI's data or other runs. Linux only.
	Sandbox bool
	Log     *log.Logger
	// PublicURL is the UI's address, such as https://conn3x.example.com,
	// for full links in webhooks. Empty leaves them as paths.
	PublicURL string
	// Mailer sends a project's notifications to its email addresses; nil
	// when the UI has no SMTP server.
	Mailer interface {
		Send(to []string, subject, body string) error
	}

	ctx   context.Context
	wg    sync.WaitGroup
	mu    sync.Mutex
	locks map[int64]*sync.Mutex
	subs  map[int64]map[chan Line]struct{}
	// active is how each run in progress here is stopped.
	active map[int64]*control
	// hide replaces each running run's credential values in its log.
	hide map[int64]*strings.Replacer
	// splayed is when each project's due drift check starts, once its
	// splay has picked a delay.
	splayed map[int64]time.Time
	// reaping are the runs Reap ended whose notices are on their way.
	reaping map[int64]bool
	// pruned is when step results past Retention were last removed.
	pruned time.Time
	// Retention is how long the fleet store keeps step results. The latest
	// facts per host are kept for good.
	Retention time.Duration
	// instance names this runner in the leases it holds when other
	// instances share the database: its store's, which its runs carry.
	instance string
}

// New makes a Runner. Cancelling ctx interrupts every running conn3x.
// When other instances share the database, it fails if it can't take this
// instance's lease, as they'd then end its runs.
func New(ctx context.Context, st *store.Store, dataDir string) (*Runner, error) {
	r := &Runner{Store: st, DataDir: dataDir, Log: log.Default(), ctx: ctx,
		locks: map[int64]*sync.Mutex{}, subs: map[int64]map[chan Line]struct{}{}, active: map[int64]*control{}, hide: map[int64]*strings.Replacer{}, splayed: map[int64]time.Time{}, reaping: map[int64]bool{}, Retention: 90 * 24 * time.Hour, instance: st.Instance()}
	if err := r.beat(); err != nil {
		return nil, err
	}
	return r, nil
}

// Wait blocks until every run has finished.
func (r *Runner) Wait() { r.wg.Wait() }

// PlanFile is where a plan run's saved plan lives, for an apply, when the
// database isn't shared; a shared one keeps it, as keepFile says.
func (r *Runner) PlanFile(runID int64) string {
	return filepath.Join(r.DataDir, "runs", fmt.Sprint(runID), "plan.bin")
}

// ReportFile is where an apply run's -report file lives, when the
// database isn't shared; a shared one keeps it, as keepFile says.
func (r *Runner) ReportFile(runID int64) string {
	return filepath.Join(r.DataDir, "runs", fmt.Sprint(runID), "report.json")
}

// keepFile keeps src as run id's file name, plan.bin or report.json: in
// the data directory, or in the database when other instances share it,
// so the one that applies a plan needn't be the one that made it.
func (r *Runner) keepFile(id int64, name, src string) error {
	b, err := ReadRunWritten(src)
	if err != nil {
		return err
	}
	if r.Store.Shared() {
		return r.Store.SaveRunFile(context.Background(), id, name, b)
	}
	dst := filepath.Join(r.DataDir, "runs", fmt.Sprint(id), name)
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o600)
}

// maxRunFile is the most a saved plan or report may hold.
const maxRunFile = 64 << 20

// ReadRunWritten reads a file a run wrote in its checkout, which the run
// could have made anything: it must be a regular file, not a link to one
// such as the credentials key, and no bigger than maxRunFile.
func ReadRunWritten(path string) ([]byte, error) {
	base := filepath.Base(path)
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("the run's %s isn't a regular file", base)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// The same file Lstat saw, not one swapped in for it since.
	if after, err := f.Stat(); err != nil || !os.SameFile(before, after) {
		return nil, fmt.Errorf("the run's %s changed as it was read", base)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxRunFile+1))
	if err == nil && len(b) > maxRunFile {
		err = fmt.Errorf("the run's %s is bigger than %d MB", base, maxRunFile>>20)
	}
	return b, err
}

// RunFile reads run id's file name that keepFile kept, or fs.ErrNotExist.
func (r *Runner) RunFile(ctx context.Context, id int64, name string) ([]byte, error) {
	if !r.Store.Shared() {
		return os.ReadFile(filepath.Join(r.DataDir, "runs", fmt.Sprint(id), name))
	}
	b, err := r.Store.RunFile(ctx, id, name)
	if errors.Is(err, store.ErrNotFound) {
		return nil, fs.ErrNotExist
	}
	return b, err
}

// HasFile says whether keepFile kept run id's file name.
func (r *Runner) HasFile(ctx context.Context, id int64, name string) bool {
	if !r.Store.Shared() {
		_, err := os.Stat(filepath.Join(r.DataDir, "runs", fmt.Sprint(id), name))
		return err == nil
	}
	ok, _ := r.Store.HasRunFile(ctx, id, name)
	return ok
}

// StartPlan queues a plan of p limited to limit, with vars, values for
// variables in p.PlanVars by name, and returns the run's ID at once. A
// limit or var PlanVarEnv refuses is an error and starts nothing. When the
// plan finishes with changes or fails, p's webhook and email hear about it.
func (r *Runner) StartPlan(ctx context.Context, p store.Project, userID int64, vars map[string]string, limit string) (int64, error) {
	limit, err := ValidatePlanLimit(limit)
	if err != nil {
		return 0, err
	}
	env, err := PlanVarEnv(p, vars)
	if err != nil {
		return 0, err
	}
	id, err := r.Store.CreatePlanRun(ctx, p.ID, userID, env, limit)
	if err != nil {
		return 0, err
	}
	r.wg.Go(func() {
		if r.run(id, p, func(ctx context.Context, env []string) error { return r.doPlan(ctx, id, p, env, nil) }) {
			r.notifyPlan(id, p)
		}
	})
	return id, nil
}

// StartApply queues an apply of plan, approved by userID, and returns the
// run's ID at once. The plan must still be the project's newest and not
// yet applied, or the error is store.ErrNotApplicable. When the apply
// fails, p's webhook and email hear about it.
func (r *Runner) StartApply(ctx context.Context, plan store.Run, p store.Project, userID int64) (int64, error) {
	id, err := r.Store.CreateApply(ctx, plan.ID, userID)
	if err != nil {
		return 0, err
	}
	r.wg.Go(func() {
		if r.run(id, p, func(ctx context.Context, env []string) error { return r.doApply(ctx, id, p, plan, env) }) {
			r.notifyApply(id, p)
		}
	})
	return id, nil
}

// StartDrift queues a drift check of p, started by userID, or by its
// schedule when userID is 0, and returns the run's ID at once. The
// schedule's is store.ErrNotApplicable while p's last check runs. When the
// check finds drift or fails, p's webhook hears about it. Only a check the
// schedule started goes on to correct or converge: one somebody started
// is for looking.
func (r *Runner) StartDrift(ctx context.Context, p store.Project, userID int64) (int64, error) {
	create := func() (int64, error) { return r.Store.CreateRun(ctx, p.ID, store.KindDrift, userID) }
	if userID == 0 {
		create = func() (int64, error) { return r.Store.CreateScheduledDrift(ctx, p.ID) }
	}
	id, err := create()
	if err != nil {
		return 0, err
	}
	r.wg.Go(func() {
		if !r.run(id, p, func(ctx context.Context, env []string) error { return r.doDrift(ctx, id, p, env) }) {
			return
		}
		r.notify(id, p)
		if userID == 0 && (p.ScheduleMode == store.ModeCorrect || p.ScheduleMode == store.ModeConverge) {
			r.correct(id, p)
		}
	})
	return id, nil
}

// StartEvent queues a drift check of p that rule started, with the event's
// body kept beside it, and returns the run's ID at once. It goes on to
// correct or converge as the rule's mode says, under the same guards as a
// schedule's.
func (r *Runner) StartEvent(ctx context.Context, p store.Project, rule store.EventRule, body string, in store.EventInput) (int64, error) {
	id, err := r.Store.CreateEventRun(ctx, rule, body, in)
	if err != nil {
		return 0, err
	}
	p.ScheduleMode = rule.Mode
	r.wg.Go(func() {
		if !r.run(id, p, func(ctx context.Context, env []string) error { return r.doDrift(ctx, id, p, env) }) {
			return
		}
		r.notify(id, p)
		if p.ScheduleMode == store.ModeCorrect || p.ScheduleMode == store.ModeConverge {
			r.correct(id, p)
		}
	})
	return id, nil
}

// eventInput adds what run id took from its event or browser form to env,
// and returns its -limit argument, if any, plus whether an event rule
// started the run.
func (r *Runner) eventInput(id int64, env []string) ([]string, []string, bool, error) {
	in, err := r.Store.RunEventInput(context.Background(), id)
	if err != nil {
		return nil, env, false, err
	}
	var limit []string
	var fromEvent bool
	if in.Limit != "" {
		limit = []string{"-limit=" + in.Limit}
		rn, err := r.Store.Run(context.Background(), id)
		if err != nil {
			return nil, env, false, err
		}
		fromEvent = rn.EventRule != ""
	}
	return limit, append(slices.Clip(env), in.Env...), fromEvent, nil
}

// MaxPlanVar is the longest value, in bytes, a plan's variable may have.
const MaxPlanVar = 4096

// planVarName is a Terraform identifier, in ASCII, as an event rule's
// variable is: a letter or _, then letters, digits, _ and -.
var planVarName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,63}$`)

// ValidatePlanVar accepts a name a project's plans may take a value for.
func ValidatePlanVar(name string) error {
	if !planVarName.MatchString(name) {
		return fmt.Errorf("variable name %q needs a letter or _, then up to 63 letters, digits, _ and -", name)
	}
	return nil
}

// ErrPlanVar is a variable a plan can't take: not on the project's list, or
// a value that is too long or has a newline or other control character.
var ErrPlanVar = errors.New("bad variable")

// PlanVarEnv turns vars into TF_VAR_<name>=value entries, in the order
// p.PlanVars lists the names. Only those names, from that list, come out:
// nothing else in a run's environment can be set this way, which is why
// it needn't pass ValidateCredentialEnv. An empty value is left out, so
// the configuration's default applies.
func PlanVarEnv(p store.Project, vars map[string]string) ([]string, error) {
	allowed := strings.Fields(p.PlanVars)
	for name := range vars {
		if !slices.Contains(allowed, name) || ValidatePlanVar(name) != nil {
			return nil, fmt.Errorf("%w: %q isn't one of the variables %s's plans may take", ErrPlanVar, name, p.Name)
		}
	}
	var env []string
	for _, name := range allowed {
		v := vars[name]
		if v == "" {
			continue
		}
		if len(v) > MaxPlanVar || strings.ContainsFunc(v, unicode.IsControl) {
			return nil, fmt.Errorf("%w: %s is longer than %d bytes or has a newline or other control character", ErrPlanVar, name, MaxPlanVar)
		}
		env = append(env, "TF_VAR_"+name+"="+v)
	}
	return env, nil
}

// ErrCancelled is why a run's context ended when somebody pressed Cancel.
var ErrCancelled = errors.New("cancelled")

// cancelGrace is how long conn3x gets after the first interrupt before
// it's killed: Conn3x's own 10 minutes for running steps to finish
// (conn3xorg/conn3x#2345), and a minute to save the state and exit.
// Hardcoded, as anything that shapes a run would be site-admin only.
var cancelGrace = 11 * time.Minute

// control is how a run in progress is stopped.
type control struct {
	ctx    context.Context
	cancel context.CancelCauseFunc
	// stopNow is closed, once, for conn3x's second interrupt.
	stopNow   chan struct{}
	cancelled sync.Once
	stopped   sync.Once
}

// Cancel stops a queued or running run, in two steps, as Conn3x v0.64.0
// takes two Ctrl-Cs. The first, Cancel, interrupts conn3x once: it starts
// no new step, lets the running ones finish, kills any still running 10
// minutes later, saves the state and releases its lock. It's killed if
// it's still going after cancelGrace. now, Stop now, interrupts it a
// second time, which kills the running steps at once and saves the
// state; conn3x-exec kills it if it hasn't exited 30 s after that. A run
// that isn't running is store.ErrNotFound.
func (r *Runner) Cancel(runID int64, now bool) error {
	r.mu.Lock()
	c := r.active[runID]
	r.mu.Unlock()
	if c != nil {
		r.interrupt(runID, c, now)
	}
	if !r.Store.Shared() {
		if c == nil {
			return store.ErrNotFound
		}
		return nil
	}
	bg := context.Background()
	if c == nil {
		// Nobody to hear it when the run's instance stopped: end it here.
		if ended, err := r.Store.EndOrphans(bg, runID, store.StatusCancelled, "", noteLine("Cancelled")); err != nil || len(ended) > 0 {
			return err
		}
	}
	// Another instance may have it; it hears through watchCancels. This
	// instance's own runs are asked too, so every instance's run page
	// shows it's stopping.
	ok, err := r.Store.RequestCancel(bg, runID, now)
	if c != nil {
		if err != nil {
			r.Log.Printf("run %d: cancel: %v", runID, err)
		}
		return nil
	}
	if err != nil || ok {
		return err
	}
	return store.ErrNotFound
}

// interrupt cancels run id, the first time, and stops it now with now.
func (r *Runner) interrupt(id int64, c *control, now bool) {
	c.cancelled.Do(func() {
		c.cancel(ErrCancelled)
		if context.Cause(c.ctx) == ErrCancelled {
			r.note(id, "Cancel: no new step starts. Steps already running get up to 10 minutes to finish; Stop now kills them at once. Either way, Conn3x saves the state.")
		}
	})
	if now {
		r.stop(id, c, "Stop now: Conn3x kills the running steps and saves the state.")
	}
}

// stop sends run id's conn3x its second interrupt, the first time,
// noting why in the run's log unless why is empty.
func (r *Runner) stop(id int64, c *control, why string) {
	c.stopped.Do(func() {
		close(c.stopNow)
		if why != "" {
			r.note(id, why)
		}
	})
}

// Stopping says whether somebody pressed Cancel on run id, so its running
// steps are finishing, and whether Stop now too.
func (r *Runner) Stopping(ctx context.Context, id int64) (cancelled, now bool, err error) {
	r.mu.Lock()
	c := r.active[id]
	r.mu.Unlock()
	if c != nil && context.Cause(c.ctx) == ErrCancelled {
		cancelled = true
		select {
		case <-c.stopNow:
			now = true
		default:
		}
	}
	if !r.Store.Shared() || now {
		return cancelled, now, nil
	}
	sc, sn, err := r.Store.CancelRequested(ctx, id)
	return cancelled || sc, now || sn, err
}

func (r *Runner) lock(projectID int64) *sync.Mutex {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.locks[projectID]
	if m == nil {
		m = &sync.Mutex{}
		r.locks[projectID] = m
	}
	return m
}

// run takes the project's turn, hands the project's credentials to do
// with its environment, and records how it ended. It says whether it did:
// a run something else ended first, as Reap does, is theirs to tell
// anybody about.
func (r *Runner) run(id int64, p store.Project, do func(ctx context.Context, env []string) error) bool {
	ctx, cancel := context.WithCancelCause(r.ctx)
	c := &control{ctx: ctx, cancel: cancel, stopNow: make(chan struct{})}
	r.mu.Lock()
	r.active[id] = c
	r.mu.Unlock()
	// The UI shutting down stops its runs now, state saved, rather than
	// wait up to 10 minutes for their running steps.
	defer context.AfterFunc(r.ctx, func() {
		r.stop(id, c, "The UI is shutting down: Conn3x kills the running steps and saves the state.")
	})()
	defer func() {
		r.mu.Lock()
		delete(r.active, id)
		delete(r.hide, id)
		r.mu.Unlock()
		cancel(nil)
	}()
	bg := context.Background()
	m := r.lock(p.ID)
	m.Lock()
	defer m.Unlock()
	// A lost lease stops the run now too: another instance may soon run
	// the project, so the steps can't be left to finish.
	release, err := r.hold(ctx, id, p.ID, func(err error) { cancel(err); r.stop(id, c, "") })
	if err == nil {
		defer release()
		if started, err := r.Store.StartRun(bg, id); err != nil {
			r.Log.Printf("run %d: %v", id, err)
		} else if !started {
			// Ended while it waited, as if this instance had stopped.
			r.Log.Printf("run %d: ended before it started, so it doesn't run", id)
			r.done(id)
			return false
		}
	}
	status, msg := store.StatusSucceeded, ""
	var env []string
	cleanup := func() {}
	if err == nil {
		env, cleanup, err = r.credentials(id, p)
	}
	if err == nil {
		err = do(ctx, append(p.EnvList(), env...))
		cleanup() // success, failure and cancel alike, before anyone hears it's done
	}
	if err != nil && context.Cause(ctx) == ErrLostLease {
		err = ErrLostLease
	}
	if err != nil && context.Cause(ctx) == ErrCancelled {
		status = store.StatusCancelled
		r.note(id, "Cancelled")
	} else if err != nil {
		status, msg = store.StatusFailed, r.scrub(id, StripANSI(err.Error()))
		r.note(id, "Error: "+msg)
	}
	finished := r.finish(id, status, msg)
	// Ended in the store now, so a Cancel while the hosts are saved says
	// there's nothing to cancel, as it will once done() has run, instead of
	// cancelling a context nothing uses and logging it as cancelled.
	r.mu.Lock()
	delete(r.active, id)
	r.mu.Unlock()
	if finished {
		if err := r.saveHosts(bg, id, p.ID); err != nil {
			r.Log.Printf("run %d: %v", id, err)
		}
	}
	r.done(id)
	return finished
}

// finish ends run id with status and msg, and says whether this call
// ended it. When the database fails to answer, the update may still have
// gone through, so it looks: the run ended as this call would end it is
// this call's. Nothing else ends a run with this one's status and msg,
// except a Cancel of a stopped instance's run, which tells nobody either.
func (r *Runner) finish(id int64, status, msg string) bool {
	bg := context.Background()
	finished, err := r.Store.FinishRun(bg, id, status, msg)
	if err == nil || finished {
		if err != nil {
			r.Log.Printf("run %d: %v", id, err)
		}
		return finished
	}
	r.Log.Printf("run %d: %v", id, err)
	rn, err := r.Store.Run(bg, id)
	if err != nil {
		r.Log.Printf("run %d: %v", id, err)
		return false
	}
	return rn.Status == status && rn.Error == msg
}

// saveHosts records how run id of project projectID came out on each host
// its lines name, in the run's hosts and the fleet store. Whoever ended
// the run calls it, once.
func (r *Runner) saveHosts(ctx context.Context, id, projectID int64) error {
	lines, _, err := r.Store.Events(ctx, id)
	if err != nil {
		return err
	}
	res := Group(lines)
	if err := r.Store.SetRunHosts(ctx, id, res.HostOutcomes()); err != nil {
		return err
	}
	return r.Store.SaveStepResults(ctx, id, projectID, res.StepResults())
}

// done tells the run's readers it has finished.
func (r *Runner) done(id int64) {
	r.mu.Lock()
	// Before anyone hears it's done, so a Cancel after that finds nothing
	// to cancel and says so, instead of cancelling a run that has ended.
	delete(r.active, id)
	for ch := range r.subs[id] {
		ch <- Line{Done: true}
		close(ch)
	}
	delete(r.subs, id)
	r.mu.Unlock()
}

// credentials opens p's credentials, hides their values in the run's log
// from now on, and writes the file ones into a fresh private directory. It
// returns the environment the run gets for them and how to remove the
// directory.
func (r *Runner) credentials(id int64, p store.Project) (env []string, cleanup func(), err error) {
	secrets, err := r.Store.Secrets(context.Background(), p.ID)
	if err != nil || len(secrets) == 0 {
		return nil, func() {}, err
	}
	r.mu.Lock()
	r.hide[id] = hider(secrets)
	r.mu.Unlock()
	dir, env, err := writeCredentials(r.credentialsDir(), secrets)
	if err != nil {
		return nil, nil, err
	}
	return env, func() { os.RemoveAll(dir) }, nil
}

var credName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ValidateCredentialName accepts a name that is an environment variable's,
// so it works as a variable, a file name and in CredentialEnv.
func ValidateCredentialName(name string) error {
	if !credName.MatchString(name) {
		return fmt.Errorf("credential name %q needs letters, digits and _ only, not starting with a digit", name)
	}
	return nil
}

// reservedEnv are variables that change how a run's programs start, load
// code or reach a host: git, ssh, the dynamic loader, the shell, conn3x and
// the language runtimes a provider or hook may start. An env credential
// named for one could run commands on this server, so none may be one.
var (
	reservedEnv       = []string{"PATH", "HOME", "SHELL", "ENV", "BASH_ENV", "IFS", "PS4", "PROMPT_COMMAND", "CDPATH", "TMPDIR", "NODE_OPTIONS", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "GCONV_PATH", "LOCPATH", "OPENSSL_CONF", "OPENSSL_ENGINES", "GLIBC_TUNABLES"}
	reservedEnvPrefix = []string{"LD_", "DYLD_", "GIT_", "SSH_", "TF_", "CONN3X_", "OPENTOFU_", "PYTHON", "PERL", "RUBY", "MALLOC_"}
)

// ValidateCredentialEnv refuses an env credential name that's one of
// reservedEnv, whatever its case.
func ValidateCredentialEnv(name string) error {
	up := strings.ToUpper(name)
	reserved := slices.Contains(reservedEnv, up)
	for _, p := range reservedEnvPrefix {
		reserved = reserved || strings.HasPrefix(up, p)
	}
	if reserved {
		return fmt.Errorf("%s changes how a run's programs start, so it can't be a credential; set it in the project's environment, which a site admin controls", name)
	}
	return nil
}

// CredentialEnv is the variable a file credential's path comes in:
// CONN3X_CRED_ and the name in upper case, so ssh_key is
// CONN3X_CRED_SSH_KEY.
func CredentialEnv(name string) string { return "CONN3X_CRED_" + strings.ToUpper(name) }

// credPrefix starts the name of each run's credentials directory.
const credPrefix = "conn3x-ui-cred-"

// credentialsDir is the one parent of every run's credentials directory,
// so a start can find what a crash left behind.
func (r *Runner) credentialsDir() string { return filepath.Join(r.DataDir, "credentials") }

// RemoveLeftovers removes the credentials directories that runs which died
// with conn3x-ui left behind, and returns how many. Call it at start,
// before any run. It removes nothing but credPrefix directories in
// credentialsDir.
func (r *Runner) RemoveLeftovers() (int, error) {
	entries, err := os.ReadDir(r.credentialsDir())
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), credPrefix) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(r.credentialsDir(), e.Name())); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// writeCredentials writes each file credential into a fresh directory in
// parent that only this user can read, and returns the directory and the
// environment: NAME=value for an env credential, CredentialEnv(NAME)=path
// for a file one.
func writeCredentials(parent string, secrets []store.Secret) (dir string, env []string, err error) {
	// Absolute, as conn3x runs in the checkout.
	if parent, err = filepath.Abs(parent); err != nil {
		return "", nil, err
	}
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", nil, err
	}
	dir, err = os.MkdirTemp(parent, credPrefix) // 0700
	if err != nil {
		return "", nil, err
	}
	for _, s := range secrets {
		if err := ValidateCredentialName(s.Name); err != nil {
			os.RemoveAll(dir)
			return "", nil, err
		}
		if s.Kind == store.CredEnv {
			if err := ValidateCredentialEnv(s.Name); err != nil {
				os.RemoveAll(dir)
				return "", nil, err
			}
			env = append(env, s.Name+"="+string(s.Value))
			continue
		}
		path := filepath.Join(dir, s.Name)
		if err := os.WriteFile(path, s.Value, 0o600); err != nil {
			os.RemoveAll(dir)
			return "", nil, err
		}
		env = append(env, CredentialEnv(s.Name)+"="+path)
	}
	return dir, env, nil
}

// hider replaces each credential value with <hidden>: as it is, as JSON
// writes it, and line by line, so a key printed in part is caught too.
// It's a backstop; nothing in conn3x-ui prints a value on purpose.
func hider(secrets []store.Secret) *strings.Replacer {
	var olds []string
	for _, s := range secrets {
		v := string(s.Value)
		olds = append(olds, v, jsonString(v, true), jsonString(v, false))
		// Lines end in LF, CRLF or a lone CR (#142).
		for _, l := range strings.FieldsFunc(v, func(r rune) bool { return r == '\r' || r == '\n' }) {
			olds = append(olds, strings.TrimSpace(l))
		}
	}
	// Longest first, so a whole value wins over one of its lines.
	slices.SortFunc(olds, func(a, b string) int { return len(b) - len(a) })
	var pairs []string
	for _, o := range olds {
		if o != "" {
			pairs = append(pairs, o, "<hidden>")
		}
	}
	return strings.NewReplacer(pairs...)
}

// jsonString is v as it appears inside a JSON string, with <, > and &
// escaped as Go's encoding/json does by default, or not.
func jsonString(v string, escapeHTML bool) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(escapeHTML)
	enc.Encode(v)
	q := strings.TrimSuffix(b.String(), "\n")
	return q[1 : len(q)-1]
}

// scrub hides the run's credential values in s.
func (r *Runner) scrub(id int64, s string) string {
	r.mu.Lock()
	h := r.hide[id]
	r.mu.Unlock()
	if h == nil {
		return s
	}
	return h.Replace(s)
}

// ErrNoHost is an event's -limit that matched no host in the project, so
// the run looked at nothing. Recording that as clean would say a host the
// alert named had no drift when it was never checked.
var ErrNoHost = errors.New("the alert's host isn't in this project: -limit matched no host, so nothing was checked")

// ErrPlanNoHost is a plan's -limit that matched no host in the project, so
// nothing was planned.
var ErrPlanNoHost = errors.New("the host limit matched no host in this project, so nothing was planned")

// limitUnmatched notes, from conn3x's warnings, whether a -limit matched
// no host at all, and which "=host" terms matched none even when others
// did (Conn3x v0.26.0 and later name each).
type limitUnmatched struct {
	fromEvent bool
	none      bool
	terms     []string
}

func (u *limitUnmatched) watch(record func(conn3xexec.Event) error) func(conn3xexec.Event) error {
	return func(ev conn3xexec.Event) error {
		if d := ev.Diagnostic; d != nil {
			if d.Summary == "-limit matched no host" {
				u.none = true
			}
			if t, ok := strings.CutPrefix(d.Summary, "-limit term ="); ok {
				if host, ok := strings.CutSuffix(t, " matched no host"); ok {
					u.terms = append(u.terms, host)
				}
			}
		}
		return record(ev)
	}
}

// noneErr is ErrNoHost (for event runs) or ErrPlanNoHost (for normal
// plans) when -limit matched no host at all, so the run checked nothing,
// and nil otherwise.
func (u *limitUnmatched) noneErr(limit []string) error {
	if len(limit) > 0 && u.none {
		if u.fromEvent {
			return ErrNoHost
		}
		return ErrPlanNoHost
	}
	return nil
}

// partial says which limited hosts weren't checked while others were, or
// "". The hosts that were checked keep their result: drift on web1 is
// still drift, and still corrected, when ghost isn't in the project.
func (u *limitUnmatched) partial(limit []string) string {
	if len(limit) == 0 || u.none || len(u.terms) == 0 {
		return ""
	}
	what := "the host limit"
	if u.fromEvent {
		what = "the alert"
	}
	return what + " names hosts this project doesn't have: " + strings.Join(u.terms, ", ") + ". They weren't checked"
}

// ErrLocalState is a configuration without a remote backend.
var ErrLocalState = errors.New("this configuration keeps its state in a local file, which would be lost with the run's temp directory. " +
	"conn3x-ui needs a remote backend, such as s3, azurerm, gcs, pg or http. Add a backend block to the configuration and plan again")

// checkout clones p's ref into a fresh temp directory and, when sha is
// set, moves to that commit instead of the ref's current head. It returns
// the directory conn3x runs in, the commit, and the run's own directory,
// which holds it all and is for the caller to remove.
func (r *Runner) checkout(ctx context.Context, id int64, p store.Project, sha string, env []string) (work, commit, tmp string, err error) {
	tmp, err = os.MkdirTemp("", "conn3x-ui-run-")
	if err != nil {
		return "", "", "", err
	}
	defer func() {
		if err != nil {
			os.RemoveAll(tmp)
		}
	}()
	repo := filepath.Join(tmp, "repo")
	if err = os.Mkdir(filepath.Join(tmp, "tmp"), 0o700); err != nil {
		return "", "", "", err
	}

	// A project saved before these checks may hold a value they refuse.
	if err = ValidateGitRef(p.GitRef); err != nil {
		return "", "", "", err
	}
	if err = ValidateRepoPath(p.Path); err != nil {
		return "", "", "", err
	}
	r.note(id, fmt.Sprintf("git clone --depth 1 --branch %s %s", p.GitRef, redactURL(p.GitURL)))
	if out, err := r.git(ctx, env, "clone", "--quiet", "--depth", "1", "--branch", p.GitRef, "--", p.GitURL, repo); err != nil {
		return "", "", "", fmt.Errorf("git clone: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if sha != "" {
		if !commitSHA.MatchString(sha) {
			return "", "", "", fmt.Errorf("the plan's commit %q isn't a commit ID", sha)
		}
		r.note(id, "git fetch --depth 1 origin "+sha)
		if out, err := r.git(ctx, env, "-C", repo, "fetch", "--quiet", "--depth", "1", "origin", sha); err != nil {
			return "", "", "", fmt.Errorf("git fetch %s: %v: %s", sha, err, strings.TrimSpace(string(out)))
		}
		if out, err := r.git(ctx, env, "-C", repo, "checkout", "--quiet", "--detach", sha); err != nil {
			return "", "", "", fmt.Errorf("git checkout %s: %v: %s", sha, err, strings.TrimSpace(string(out)))
		}
	}
	head, err := r.git(ctx, env, "-C", repo, "rev-parse", "HEAD")
	if err != nil {
		return "", "", "", fmt.Errorf("git rev-parse: %v", err)
	}
	commit = strings.TrimSpace(string(head))
	r.Store.SetRunCommit(context.Background(), id, commit)
	r.note(id, "at commit "+commit)

	if work, err = workDir(repo, p.Path); err != nil {
		return "", "", "", err
	}
	return work, commit, tmp, nil
}

// doPlan plans and saves the plan file. after, when set, reads the plan in
// the checkout, c.Dir, before it's removed.
func (r *Runner) doPlan(ctx context.Context, id int64, p store.Project, env []string, after func(c *conn3xexec.Conn3x) error) error {
	limit, env, fromEvent, err := r.eventInput(id, env)
	if err != nil {
		return err
	}
	work, _, tmp, err := r.checkout(ctx, id, p, "", env)
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	c, err := r.conn3x(id, p, tmp, work, env)
	if err != nil {
		return err
	}
	r.note(id, "conn3x init -input=false -no-color")
	if err := c.Run(ctx, r.record(id), "init", "-input=false", "-no-color"); err != nil {
		return fmt.Errorf("init: %w", err)
	}
	// init writes the backend it configured here; no file means the default,
	// local state. Checking it beats guessing from the configuration, which
	// may put its backend in any .tf file or a module.
	if t, err := backendType(work); err != nil {
		return err
	} else if t == "local" {
		return ErrLocalState
	}
	args := append([]string{"plan", "-input=false", "-no-color", "-out=plan.bin"}, limit...)
	r.note(id, conn3xCommandLine(args))
	unmatched := limitUnmatched{fromEvent: fromEvent}
	planErr := c.Run(ctx, unmatched.watch(r.record(id)), args[0], args[1:]...)
	if planErr != nil {
		return fmt.Errorf("plan: %w", planErr)
	}
	if err := unmatched.noneErr(limit); err != nil {
		return err
	}
	if msg := unmatched.partial(limit); msg != "" {
		r.note(id, upperFirst(msg)+"; the plan covers the others.")
	}
	if err := r.keepFile(id, "plan.bin", filepath.Join(work, "plan.bin")); err != nil {
		return err
	}
	r.saveFacts(ctx, id, p, c)
	if after != nil {
		return after(c)
	}
	return nil
}

// doDrift refreshes the state against the hosts without planning any
// change. -detailed-exitcode makes conn3x exit 2 when something drifted.
func (r *Runner) doDrift(ctx context.Context, id int64, p store.Project, env []string) error {
	limit, env, fromEvent, err := r.eventInput(id, env)
	if err != nil {
		return err
	}
	work, _, tmp, err := r.checkout(ctx, id, p, "", env)
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	c, err := r.conn3x(id, p, tmp, work, env)
	if err != nil {
		return err
	}
	r.note(id, "conn3x init -input=false -no-color")
	if err := c.Run(ctx, r.record(id), "init", "-input=false", "-no-color"); err != nil {
		return fmt.Errorf("init: %w", err)
	}
	if t, err := backendType(work); err != nil {
		return err
	} else if t == "local" {
		return ErrLocalState
	}
	args := append([]string{"plan", "-refresh-only", "-detailed-exitcode", "-input=false", "-no-color", "-out=plan.bin"}, limit...)
	r.note(id, conn3xCommandLine(args))
	outcome := store.OutcomeClean
	unmatched := limitUnmatched{fromEvent: fromEvent}
	err = c.Run(ctx, unmatched.watch(r.record(id)), args[0], args[1:]...)
	var exit *conn3xexec.ExitError
	if errors.As(err, &exit) && exit.Code == 2 {
		outcome, err = store.OutcomeDrift, nil
		// Unreadable, the exit code stands: drift is the safe reading.
		if pl, serr := showPlan(ctx, c.Path, c.Dir, c.Env); serr == nil && onlyHandlersDrifted(pl) {
			outcome = store.OutcomeClean
			r.note(id, "No drift: the only change is handlers that ran in the last apply, which isn't drift.")
		}
	}
	if err != nil {
		return fmt.Errorf("plan: %w", err)
	}
	if err := unmatched.noneErr(limit); err != nil {
		return err
	}
	r.saveFacts(ctx, id, p, c)
	// Drift on the hosts that were checked stands, and goes on to be
	// corrected. With none, the run fails before any outcome is stored, so
	// it never shows as clean for hosts nothing looked at.
	msg := unmatched.partial(limit)
	if msg != "" && outcome != store.OutcomeDrift {
		return errors.New(msg + ", so the run can't say they have no drift")
	}
	if err := r.Store.SetRunOutcome(context.Background(), id, outcome); err != nil {
		return err
	}
	if msg != "" {
		r.note(id, upperFirst(msg)+"; the drift found on the others stands.")
	}
	return nil
}

// doApply checks out the commit plan was made from and applies its saved
// plan file. A plan that no longer matches the state is refused by conn3x
// itself, and that error ends the run.
func (r *Runner) doApply(ctx context.Context, id int64, p store.Project, plan store.Run, env []string) error {
	work, _, tmp, err := r.checkout(ctx, id, p, plan.CommitSHA, env)
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	b, err := r.RunFile(ctx, plan.ID, "plan.bin")
	if err == nil {
		err = os.WriteFile(filepath.Join(work, "plan.bin"), b, 0o600)
	}
	if err != nil {
		return fmt.Errorf("plan %d has no saved plan file: %w", plan.ID, err)
	}
	c, err := r.conn3x(id, p, tmp, work, env)
	if err != nil {
		return err
	}
	r.note(id, "conn3x init -input=false -no-color")
	if err := c.Run(ctx, r.record(id), "init", "-input=false", "-no-color"); err != nil {
		return fmt.Errorf("init: %w", err)
	}
	r.note(id, fmt.Sprintf("conn3x apply -input=false -no-color -report=report.json plan.bin (plan %d)", plan.ID))
	// -report doesn't go with -json, so the stream goes to a file instead.
	// The report is written in the checkout, since a sandboxed run can't
	// write to the data directory, and copied there after, even when the
	// apply failed part way.
	applyErr := c.RunInto(ctx, r.record(id), filepath.Join(work, "stream.json"), "apply", "-input=false", "-no-color", "-report=report.json", "plan.bin")
	if err := r.keepFile(id, "report.json", filepath.Join(work, "report.json")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if applyErr != nil {
		return fmt.Errorf("apply: %w", applyErr)
	}
	return nil
}

// conn3x is how a run starts conn3x in work. When the runner sandboxes
// runs, conn3x can write only in tmp, the run's own directory, and read
// only the system's directories, its credential files and a few of the
// home directory's settings.
func (r *Runner) conn3x(id int64, p store.Project, tmp, work string, env []string) (*conn3xexec.Conn3x, error) {
	c := &conn3xexec.Conn3x{Path: p.Conn3xPath, Dir: work, Env: env, Stderr: noteWriter{r, id}, Grace: cancelGrace}
	r.mu.Lock()
	if ctl := r.active[id]; ctl != nil {
		c.Stop = ctl.stopNow
	}
	r.mu.Unlock()
	if !r.Sandbox {
		return c, nil
	}
	prog := p.Conn3xPath
	if prog == "" {
		prog = "conn3x"
	}
	pol := sandbox.Policy{Write: []string{tmp}}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		switch {
		case strings.HasPrefix(k, "CONN3X_CRED_"):
			pol.Read = append(pol.Read, v)
		case k == "TF_PLUGIN_CACHE_DIR":
			pol.Write = append(pol.Write, v)
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		for _, f := range []string{".ssh", ".terraform.d", ".terraformrc", ".tofurc"} {
			pol.Read = append(pol.Read, filepath.Join(home, f))
		}
	}
	path, v, err := sandbox.Command(prog, pol)
	if err != nil {
		return nil, err
	}
	// Last, so neither wins over the project's own variables' names.
	c.Path, c.Env = path, append(slices.Clip(env), "TMPDIR="+filepath.Join(tmp, "tmp"), v)
	return c, nil
}

// commitSHA is a full SHA-1 or SHA-256 commit ID, all git takes here.
var commitSHA = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

// redactURL hides a password or token in a URL, for the run's log.
func redactURL(u string) string {
	if p, err := url.Parse(u); err == nil && p.User != nil {
		p.User = url.User("redacted")
		return p.String()
	}
	return u
}

// workDir is path inside the clone at repo. Symlinks are followed before
// the check, since the repo is untrusted and a link could point anywhere,
// and the run writes its plan file there.
func workDir(repo, path string) (string, error) {
	root, err := filepath.EvalSymlinks(repo)
	if err != nil {
		return "", err
	}
	work, err := filepath.EvalSymlinks(filepath.Join(root, filepath.FromSlash(path)))
	if err != nil {
		return "", fmt.Errorf("path %q is not a directory in the repository", path)
	}
	rel, err := filepath.Rel(root, work)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q leaves the repository", path)
	}
	// A symlink in the repository can still point into .git, where the
	// plan file would sit beside the clone's hooks and config.
	if first, _, _ := strings.Cut(rel, string(filepath.Separator)); strings.EqualFold(first, ".git") {
		return "", fmt.Errorf("path %q leads into the repository's .git directory", path)
	}
	if st, err := os.Stat(work); err != nil || !st.IsDir() {
		return "", fmt.Errorf("path %q is not a directory in the repository", path)
	}
	return work, nil
}

// git runs git with the run's environment, so a project's credentials can
// set GIT_SSH_COMMAND or GIT_CONFIG_* for its own repository.
func (r *Runner) git(ctx context.Context, env []string, args ...string) ([]byte, error) {
	git := r.Git
	if git == "" {
		git = "git"
	}
	cmd := exec.CommandContext(ctx, git, args...)
	// Never hang on a password or host-key prompt nobody can answer, and
	// never let the environment widen the protocols, which ext:: would.
	// The UI's own settings come last, so nothing in env replaces them.
	cmd.Env = append(append(os.Environ(), env...), "GIT_SSH_COMMAND=ssh -o BatchMode=yes", "GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL=https:ssh:http")
	return cmd.CombinedOutput()
}

func backendType(work string) (string, error) {
	b, err := os.ReadFile(filepath.Join(work, ".terraform", "terraform.tfstate"))
	if errors.Is(err, fs.ErrNotExist) {
		return "local", nil
	}
	if err != nil {
		return "", err
	}
	var s struct {
		Backend struct{ Type string } `json:"backend"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return "", fmt.Errorf(".terraform/terraform.tfstate: %w", err)
	}
	if s.Backend.Type == "" {
		return "local", nil
	}
	return s.Backend.Type, nil
}

// record stores each event and notes the Conn3x version.
func (r *Runner) record(id int64) func(conn3xexec.Event) error {
	return func(ev conn3xexec.Event) error {
		if ev.Type == "version" && ev.Conn3x != "" {
			r.Store.SetRunVersion(context.Background(), id, ev.Conn3x)
		}
		return r.emit(id, ev.Raw)
	}
}

// conn3xCommandLine formats a conn3x invocation for run logs, quoting any
// -limit= value so spaces or flag-like text inside a host pattern don't read
// as separate command-line flags.
func conn3xCommandLine(args []string) string {
	formatted := make([]string, len(args))
	for i, arg := range args {
		if limit, ok := strings.CutPrefix(arg, "-limit="); ok {
			formatted[i] = fmt.Sprintf("-limit=%q", limit)
		} else {
			formatted[i] = arg
		}
	}
	return "conn3x " + strings.Join(formatted, " ")
}

// note adds a line of conn3x-ui's own to the run, as a conn3x_ui event, so
// the log reads in order and Group can show it.
func (r *Runner) note(id int64, msg string) {
	r.emit(id, noteLine(msg))
}

func noteLine(msg string) []byte {
	line, _ := json.Marshal(map[string]any{"@level": "info", "@message": msg, "@timestamp": time.Now(), "type": "conn3x_ui"})
	return line
}

func (r *Runner) emit(id int64, line []byte) error {
	// Escapes go before the masks, so a secret a colour code split is
	// whole when they look for it.
	line = []byte(r.scrub(id, string(stripLine(line))))
	seq, err := r.Store.AppendEvent(context.Background(), id, line)
	if err != nil {
		r.Log.Printf("run %d: %v", id, err)
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for ch := range r.subs[id] {
		select {
		case ch <- Line{Seq: seq, Data: line}:
		default:
			// A reader this far behind reconnects and catches up from the
			// database, so drop it rather than block the run.
			delete(r.subs[id], ch)
			close(ch)
		}
	}
	return nil
}

// Subscribe returns a channel of the run's lines from now on, closed after
// Done. Call stop when done reading.
func (r *Runner) Subscribe(runID int64) (lines <-chan Line, stop func()) {
	ch := make(chan Line, 256)
	r.mu.Lock()
	if r.subs[runID] == nil {
		r.subs[runID] = map[chan Line]struct{}{}
	}
	r.subs[runID][ch] = struct{}{}
	r.mu.Unlock()
	return ch, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if _, ok := r.subs[runID][ch]; ok {
			delete(r.subs[runID], ch)
			close(ch)
		}
	}
}

// noteWriter turns conn3x's stderr into conn3x_ui lines, without the
// terminal escapes a provider or an older conn3x may still write.
type noteWriter struct {
	r  *Runner
	id int64
}

func (w noteWriter) Write(b []byte) (int, error) {
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		if l = StripANSI(l); l != "" {
			w.r.note(w.id, "stderr: "+l)
		}
	}
	return len(b), nil
}

// ValidateGitRef applies git check-ref-format --branch's rules, so a branch
// or tag that git could never have is refused on the form, not at clone.
func ValidateGitRef(ref string) error {
	bad := func() error { return fmt.Errorf("%q isn't a branch or tag name git accepts", ref) }
	switch {
	case ref == "", ref == "@", ref == "HEAD", strings.HasPrefix(ref, "-"),
		strings.HasPrefix(ref, "/"), strings.HasSuffix(ref, "/"), strings.HasSuffix(ref, "."),
		strings.Contains(ref, ".."), strings.Contains(ref, "//"), strings.Contains(ref, "@{"),
		strings.ContainsAny(ref, " ~^:?*[\\\x7f"):
		return bad()
	}
	for _, c := range ref {
		if c < 0x20 {
			return bad()
		}
	}
	for _, part := range strings.Split(ref, "/") {
		if strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock") {
			return bad()
		}
	}
	return nil
}

// ValidateRepoPath accepts a clean, relative, slash-separated path that
// stays inside the repository and out of its .git; "." is the repository
// itself.
func ValidateRepoPath(p string) error {
	switch {
	case p != path.Clean(p), path.IsAbs(p), p == "..", strings.HasPrefix(p, "../"), strings.ContainsAny(p, "\\\x7f"):
		return errors.New("the path must be inside the repository, like circuits/web")
	}
	// A run writes its plan file into the path, so .git would let it reach
	// the clone's hooks and config; case-insensitive for macOS and Windows.
	for _, part := range strings.Split(p, "/") {
		if strings.EqualFold(part, ".git") {
			return errors.New("the path can't be in the repository's .git directory")
		}
	}
	for _, c := range p {
		if c < 0x20 {
			return errors.New("the path can't hold control characters")
		}
	}
	return nil
}

var scpLike = regexp.MustCompile(`^(?:[\w.-]+@)?[\w.-]+:[\w./~-][^\s:]*$`)

// ValidateGitURL accepts https://, ssh:// and user@host:path, plus http://
// to this machine for a lab Git server. file:// and ext:: would run or
// read what the UI's host has, so they're out, as is anything git could
// take for an option.
func ValidateGitURL(u string) error {
	switch {
	case u == "":
		return errors.New("a Git URL is needed")
	case strings.HasPrefix(u, "-"):
		return errors.New("a Git URL can't start with -")
	case strings.HasPrefix(u, "https://"), strings.HasPrefix(u, "ssh://"), strings.HasPrefix(u, "http://"):
		p, err := url.Parse(u)
		if err != nil || p.Host == "" {
			return errors.New("that isn't a URL git can clone")
		}
		if p.Scheme == "http" {
			if ip := net.ParseIP(p.Hostname()); p.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
				return errors.New("http:// is allowed only to localhost; use https:// or ssh")
			}
		}
		return nil
	case strings.Contains(u, "://"), !scpLike.MatchString(u):
		return errors.New("use https://host/repo, ssh://host/repo or user@host:repo")
	}
	return nil
}
