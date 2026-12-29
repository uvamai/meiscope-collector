package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/statedir"
)

// shareMode takes statedir.PrivacyLock of the state directory dir, shared with
// every other process that collects, and reports whether dir holds an
// identity. While one of them has it, no command can change how observations
// are sent.
//
// On a host that is not enrolled the lock is given back at once and l is nil:
// enrol needs it alone, also beside a service that was started too early. A
// directory that is not there is no error; one that cannot be read is, because
// nobody can tell then in which form observations are sent. An error with
// enrolled set means that only the lock is missing.
func shareMode(ctx context.Context, dir string, wait time.Duration) (l *statedir.Lock, enrolled bool, err error) {
	l, lockErr := takeMode(ctx, dir, wait)
	enrolled, err = identity.Exists(dir)
	if err != nil {
		err = tell("the state directory could not be read, so nobody can tell whether host names may be sent: run the command as root or as the user of the service, or check MEISCOPE_STATE_DIR", err)
	}
	if err != nil || !enrolled {
		giveBack(l)
		return nil, false, err
	}
	return l, true, lockErr
}

func takeMode(ctx context.Context, dir string, wait time.Duration) (*statedir.Lock, error) {
	d, err := statedir.Open(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }()
	return d.Lock(ctx, statedir.PrivacyLock, statedir.Shared, wait)
}

// holdMode is shareMode for a command that collects, and then looks at the mode
// (modeToCollect): with an error nothing may be collected. policy is the mode,
// and release gives the lock back. held is false on a host that is not enrolled:
// the command then must not use an identity that appears later
// (enrolledCoreClient).
func holdMode(ctx context.Context, getenv func(string) string) (policy privacy.Policy, held bool, release func(), err error) {
	l, enrolled, err := shareMode(ctx, stateDir(getenv), statedir.LockWait)
	if errors.Is(err, statedir.ErrLocked) {
		return privacy.Policy{}, false, nil, tell("another command is changing the setup of this collector: run this one again when it has ended", fmt.Errorf("another command is changing the setup of this collector: run this one again when it has ended (%w)", err))
	}
	if err != nil {
		return privacy.Policy{}, false, nil, err
	}
	if policy, err = modeToCollect(ctx, getenv, enrolled); err != nil {
		giveBack(l)
		return privacy.Policy{}, false, nil, err
	}
	return policy, l != nil, func() { giveBack(l) }, nil
}

func giveBack(l *statedir.Lock) {
	if l != nil {
		_ = l.Unlock()
	}
}

// modeLockMessage is logged when the service cannot take the lock.
const modeLockMessage = "the lock " + statedir.PrivacyLock + " in the state directory cannot be taken: nothing is scanned or polled until it can; the certificate is still renewed; trying again every minute"

// modeRetry is the wait between two tries of the service for the lock. A
// variable for tests.
var modeRetry = time.Minute

// waitForMode returns when the service holds the lock, which run may have
// taken before, or false when ctx ends.
func (rt *enrolledRuntime) waitForMode(ctx context.Context) bool {
	last := ""
	for !rt.hasMode() {
		l, _, err := shareMode(ctx, rt.store.Dir(), 0)
		if l != nil && err == nil {
			rt.mu.Lock()
			rt.mode = l
			rt.mu.Unlock()
			if last != "" {
				rt.log.InfoContext(ctx, "the lock is taken: scanning and polling start", "lock", statedir.PrivacyLock)
			}
			return true
		}
		wait := modeRetry
		switch {
		case ctx.Err() != nil:
			return false
		case errors.Is(err, statedir.ErrOrder):
			wait = time.Second // this process is writing a renewed certificate
		case err == nil:
			err = plain("the identity is gone from the state directory")
		}
		level := slog.LevelDebug
		if err.Error() != last && !errors.Is(err, statedir.ErrOrder) {
			level, last = slog.LevelError, err.Error()
		}
		rt.log.Log(ctx, level, modeLockMessage, "error", err)
		if rt.clk.Sleep(ctx, wait) != nil {
			return false
		}
	}
	return true
}

// loadMode reads the mode, once and after waitForMode, never before: a command
// may have changed it while the service waited. It reports whether anything may
// be collected.
func (rt *enrolledRuntime) loadMode(ctx context.Context) bool {
	p, err := rt.readMode(ctx)
	rt.shown.set(p) // before anything can be logged that was collected
	rt.mu.Lock()
	rt.policy, rt.policyErr = p, err
	rt.startPolicy, rt.startErr = p, err
	rt.rechecking = false
	rt.modeLoaded = true
	rt.mu.Unlock()
	// The stop file is read only now, after the mode: a hashing collector (its
	// key is known here) removes a stale stop instead of being blocked by it
	// for good. The command paths (adapter run, ct-poll) do the same order.
	rt.dm.loadStop()
	switch {
	case err != nil:
		rt.log.ErrorContext(ctx, blockedByModeMessage, "error", err)
	case p.KeyID() != "":
		rt.log.InfoContext(ctx, "metadata-only mode is on: host names are sent as hashes", "key_id", p.KeyID())
	}
	return err == nil
}

// blockedByModeMessage is logged when the mode does not allow the service to
// collect, at the start or after a change of the mode: the block then stays
// until the service is restarted.
const blockedByModeMessage = "nothing is scanned or polled; the certificate is still renewed and scopes are still fetched; restart the service when the cause is removed"

// recheckBlockedMessage is logged when the one-minute re-check of the
// credential files blocks the service: it looks again every minute and goes on
// by itself once the cause is removed.
const recheckBlockedMessage = "nothing is scanned or polled; the certificate is still renewed and scopes are still fetched; the cause is checked again every minute and scanning and polling go on by themselves once it is removed"

// modeResumedMessage is logged when the one-minute re-check finds the
// credential files right again after it had blocked the service. The line has
// no path and no key.
const modeResumedMessage = "the credential files are right again: scanning and polling resume"

// mayCollect reports whether the service has a mode to collect in.
func (rt *enrolledRuntime) mayCollect() bool { return rt.currentMode().Valid() }

// currentMode is the modeSource of the service.
func (rt *enrolledRuntime) currentMode() privacy.Policy {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.policy
}

func (rt *enrolledRuntime) hasMode() bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.mode != nil
}
