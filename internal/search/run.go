package search

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net/netip"
	"slices"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/runner"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// The fixed numbers a search is held to, whatever the order says.
const (
	// Piece is the longest one run may take before it saves its position and
	// lets due normal scans go first.
	Piece = 10 * time.Minute
	// TrialPercent of the random order runs first, as a sample of the whole
	// range, not its first addresses.
	TrialPercent = 1.0
	// TrialWait is how long the search waits after the trial before it
	// re-contacts the addresses that answered.
	TrialWait = 10 * time.Minute
	// StartDelay is the least time between the start and the first connection,
	// so a crash-and-restart loop does not hammer the first address.
	StartDelay = 2 * time.Second
	// OwnErrorLimit is how many own-side errors in a row stop the search.
	OwnErrorLimit = 20
	// HealthInterval is how often the health check asks the pool.
	HealthInterval = time.Minute
	// HealthBatch is how many pool addresses the health check asks in turn.
	HealthBatch = 6
	// PoolBreak is the break after which the pool is asked once, like the
	// candidates.
	PoolBreak = 60 * time.Minute
	// SilenceMin and SilenceMax bound the two silences that mark a failure.
	SilenceMin = 30 * time.Second
	SilenceMax = 60 * time.Second
)

// The printed texts of the search.
const (
	ownErrorText       = "Your collector cannot reach this network. Check routing and firewall."
	noKnownServersText = "None of the known servers answers. Check the network."
	noCandidatesText   = "This search has no health check yet, because no server in these ranges is known."
)

// ErrStoppedUntilContinued reports that a search stopped until a person
// continues it.
var ErrStoppedUntilContinued = errors.New("search stopped until a person continues it")

// errExpired reports that the order's own end time has passed: the contact
// must not be made, and the search is over.
var errExpired = errors.New("search order has ended")

// errExcluded reports that the address or port was taken out of the order.
var errExcluded = errors.New("address or port taken out of the order")

// ProbeOutcome is what one probe attempt found. Outcome is a submit.Outcome*
// value ("" means nothing to report); OwnError reports a failure on the
// collector's own side (no route, no free sockets or addresses, not permitted),
// counted apart from "no answer". A refused connection counts as an answer for
// the trial, but not for the health check.
type ProbeOutcome struct {
	Outcome  string
	OwnError bool
	Refused  bool              // a local line forbade the address; nothing was sent
	Chain    [][]byte          // the served chain, when a certificate was seen
	TLS      *submit.TLSParams // the session, when a certificate was seen
}

// answered reports whether the outcome is an answer at all: a certificate, a
// reached server or a refused connection. Only a timeout or an own-side error
// is not an answer. The trial uses this: a refused connection counts.
func (p ProbeOutcome) answered() bool {
	switch p.Outcome {
	case submit.OutcomeCertSeen, submit.OutcomeReached, submit.OutcomeRefused:
		return true
	}
	return false
}

// responded reports whether the server actually responded: a certificate or a
// reached server. The health check uses this: "silent" means no answer or
// refused.
func (p ProbeOutcome) responded() bool {
	return p.Outcome == submit.OutcomeCertSeen || p.Outcome == submit.OutcomeReached
}

// Options configure a search run. Probe and Emit are hooks the tests replace
// with a fake dialer; no real network and no sleep over 50 ms is needed.
type Options struct {
	Clock            clock.Clock
	Pacing           *runner.SharedPacer
	Policy           scope.ScanPolicy // the search's own limits (1/s, burst 1, 5 s)
	MaxPerSecond     int              // the total rate, 1..10
	Probe            func(ctx context.Context, addr netip.Addr, port int) ProbeOutcome
	Emit             func(submit.Observation) error
	Logger           *slog.Logger // nil: no log; the log holds totals only
	NotAfter         time.Time    // the order's own end time
	HealthCandidates []Endpoint   // known servers to seed the health check, at most 50

	// SkipAddrs and SkipPorts are addresses and ports taken out of the order;
	// the search goes on without them, in the same order.
	SkipAddrs map[netip.Addr]bool
	SkipPorts map[int]bool
	// LeftOut are the /24 blocks a hashing collector leaves out
	// (scope.(*Scope).LeftOutBlocks). Their addresses are in SkipAddrs, so
	// nothing there is contacted; the judge at the finish passes them over.
	LeftOut []netip.Prefix

	// Save, when set, is called with the state before the first connection of
	// the search proper, so the starts-without-progress count is on disk before
	// a crash can lose it.
	Save func(State) error
	// Paused, when set, reports whether the collector is paused; a paused
	// search stops contacting anything until it is resumed.
	Paused func() bool

	// dialer is the guarded probe of a wired search (NewGuarded). Only the
	// package's own tests run without it, with Probe as a fake dialer.
	dialer *runner.SearchDialer
}

// ErrUnguarded refuses to build a search that would not keep every guard of
// an ordinary scan: the collector's guarded probe, with its local deny and
// allow lines and the always-refused address classes, and the one pacer that
// ordinary scans use.
var ErrUnguarded = errors.New("search refused: it must use the collector's guarded probe and shared pacer")

// NewGuarded builds the runner a collector runs: d must be the runner's
// guarded probe (runner.(*Runner).SearchDialer) and o.Pacing the pacer that
// ordinary scans use (d.Pacer()); no other probe function may be given. The
// pause of that runner also pauses the search.
func NewGuarded(o Options, d *runner.SearchDialer, secret [32]byte, addrs []netip.Addr, ports []int) (*Runner, error) {
	switch {
	case !d.Built():
		return nil, fmt.Errorf("%w: the probe is not the collector's guarded probe", ErrUnguarded)
	case o.Probe != nil:
		return nil, fmt.Errorf("%w: a probe function was given beside the guarded probe", ErrUnguarded)
	case o.Pacing == nil:
		return nil, fmt.Errorf("%w: no pacer", ErrUnguarded)
	case o.Pacing != d.Pacer():
		return nil, fmt.Errorf("%w: the pacer is not the one ordinary scans use", ErrUnguarded)
	case o.Emit == nil:
		return nil, fmt.Errorf("%w: results have nowhere to go", ErrUnguarded)
	}
	paused := o.Paused
	o.Paused = func() bool { return d.Paused() || (paused != nil && paused()) }
	o.dialer = d
	return newRunner(o, secret, addrs, ports), nil
}

// Runner runs one search, piece by piece. The later job wires it to the
// schedule; a search order is still refused at verification.
type Runner struct {
	o          Options
	ports      []int
	totalRate  float64
	attemptSeq []attempt // the flattened (port, address) order
	checks     int       // how many health checks have run, for the rotation
	addrs      map[netip.Addr]bool

	// st and h are the state and health check of the run in progress, which
	// the probe rule (mayContact) reads.
	st *State
	h  *Health

	// silences counts timeouts in a row per network, for the back-off of a
	// search without a health check.
	silences map[netip.Prefix]int
}

// attempt is one (port, address) place in the random order.
type attempt struct {
	port int
	addr netip.Addr
}

// newRunner builds the runner over the search's addresses (in random order) and
// ports. The same order is used for every port. A collector builds it only
// through NewGuarded; the package's tests build it with a fake dialer.
func newRunner(o Options, secret [32]byte, addrs []netip.Addr, ports []int) *Runner {
	if o.Clock == nil {
		o.Clock = clock.System{}
	}
	order := NewOrder(secret, addrs).Addresses()
	var seq []attempt
	for _, port := range ports {
		for _, a := range order {
			seq = append(seq, attempt{port: port, addr: a})
		}
	}
	set := make(map[netip.Addr]bool, len(order))
	for _, a := range order {
		set[a] = true
	}
	return &Runner{o: o, ports: ports, totalRate: float64(o.MaxPerSecond), attemptSeq: seq, addrs: set}
}

// trialSize is how many (port, address) places the trial probes: one percent
// of the random order, at least one and at most all of them.
func (r *Runner) trialSize() int {
	n := int(math.Ceil(float64(len(r.attemptSeq)) * TrialPercent / 100))
	return min(max(n, 1), len(r.attemptSeq))
}

// HealthCandidates returns how many candidates the runner was given to seed
// the health check (before the MaxPool cap and the order's own checks).
func (r *Runner) HealthCandidates() int { return len(r.o.HealthCandidates) }

// paused reports whether the collector is paused (always false when no pause
// function was given).
func (r *Runner) paused() bool { return r.o.Paused != nil && r.o.Paused() }

// Paused reports whether the runner takes no new contact now because the
// collector is paused or the caller asked the piece to end (Options.Paused).
// Contacts already open finish and their results are emitted.
func (r *Runner) Paused() bool { return r.paused() }

// ReserveAhead is how many places of the sweep the position on disk is moved
// past before they are contacted: at most this many are left out after a
// crash (6.4 s at 10 per second), and the file is written once per that many.
const ReserveAhead = 64

// Report summarises one run of a search.
type Report struct {
	Planned   int
	Attempts  int
	Outcomes  map[string]int
	NotRun    int
	OwnErrors int
	Refused   int    // places a local line forbade; nothing was sent
	Stopped   bool   // stopped until a person continues
	Expired   bool   // the order's own end time passed
	Text      string // a printed text: a stop, or the note that the search has no health check yet
}

// Run runs one piece of the search from the saved position: the health-check
// seeding, then the 1 % trial (probe, 10-minute wait, re-contact), then the
// random order port by port, paced by the shared pacer and checked every
// minute. It stops early when the piece time, the order's end time, the scan
// window or a stop rule is reached, and returns the updated state (the caller
// saves it, after the results are in the buffer).
//
// With Options.Save the sweep writes its position ahead: before a place is
// contacted, the position on disk is already past it (ReserveAhead places at
// a time), so a crash leaves at most that many places out and contacts none
// twice.
func (r *Runner) Run(ctx context.Context, state State) (ret State, rep Report, err error) {
	rep = Report{Planned: len(r.attemptSeq), Outcomes: map[string]int{}}

	h := NewHealth()
	r.st, r.h = &state, h
	h.SetPool(state.Pool)
	h.SetPoolPorts(state.PoolPorts)
	h.MarkChecked(state.HealthLastCheck)
	for p, at := range state.SkippedAt {
		h.skipped[p] = at
	}
	defer func() {
		// The pool, its ports and the health-check time go back into the
		// position whatever path returns. The skipped blocks and their times are
		// written by the skip paths directly.
		state.Pool = h.Pool()
		state.PoolPorts = h.PoolPorts()
		state.HealthLastCheck = h.LastCheck()
		ret = state
		if r.o.Logger != nil {
			// The log holds totals only: never an address, the secret or the
			// position.
			r.o.Logger.InfoContext(ctx, "search piece finished",
				"planned", rep.Planned, "attempts", rep.Attempts, "not_run", rep.NotRun,
				"own_errors", rep.OwnErrors, "outcomes", rep.Outcomes,
				"stopped", rep.Stopped, "expired", rep.Expired)
		}
	}()

	if state.Stopped {
		// The search stopped until a person continues it; it does not run on.
		rep.Stopped = true
		return state, rep, ErrStoppedUntilContinued
	}
	if state.Secret == [32]byte{} {
		// The search finished: nothing to run. The next search starts via Start.
		return state, rep, nil
	}

	now := r.o.Clock.Now()
	if !r.o.NotAfter.IsZero() && !now.Before(r.o.NotAfter) {
		// The order's own end passed: no contact, and the report says expired.
		rep.Expired = true
		rep.NotRun = len(r.attemptSeq)
		return state, rep, nil
	}
	if !r.o.Policy.InWindow(now) {
		// The window is closed: no contact, and the search waits for it to open.
		// This is not "no known server answers".
		rep.NotRun = len(r.attemptSeq)
		return state, rep, nil
	}
	if r.paused() {
		// The collector is paused: no contact, and the piece ends quietly. This
		// is a wait, so it is not counted as a start without progress.
		rep.NotRun = len(r.attemptSeq)
		return state, rep, nil
	}

	// The first connection comes at least StartDelay after the start, so a
	// crash-and-restart loop does not hammer the first address.
	if err := r.o.Clock.Sleep(ctx, StartDelay); err != nil {
		return state, rep, err
	}

	now = r.o.Clock.Now()
	deadline := now.Add(Piece)

	// A run that only waits for the trial does not count as a start without
	// progress. Every other run will contact something (seed, re-ask, the trial
	// or the search), so its count is raised and saved before the first contact:
	// a crash in the seed, the trial or the search is then on disk.
	onlyWaits := !state.TrialPassed && !state.TrialWaitUntil.IsZero() && now.Before(state.TrialWaitUntil)
	if !onlyWaits {
		state.StartsWithoutProgress++
		if state.StartsWithoutProgress >= 3 {
			state.stop(StopRepeatedRestarts)
			rep.Stopped = true
		}
		if r.o.Save != nil {
			if err := r.o.Save(state); err != nil {
				return state, rep, err
			}
		}
		if state.Stopped {
			return state, rep, nil
		}
	}

	// The health check: seed from the candidates once, re-ask the pool after a
	// long break, then check it every minute while the search runs.
	if state.HealthLastCheck.IsZero() {
		stop, err := r.seedHealth(ctx, h, &state, &rep, now)
		if stop {
			return state, rep, nil
		}
		if err != nil {
			return state, rep, r.stopPiece(&rep, err)
		}
	} else if now.Before(state.HealthLastCheck) || now.Sub(state.HealthLastCheck) > PoolBreak {
		stop, err := r.reaskPool(ctx, h, &state, &rep, now)
		if stop {
			return state, rep, nil
		}
		if err != nil {
			return state, rep, r.stopPiece(&rep, err)
		}
	}

	// The trial, when it has not passed yet: probe the sample, wait 10 minutes,
	// re-contact the addresses that answered.
	if !state.TrialPassed {
		if err := r.runTrial(ctx, &state, &rep, deadline); err != nil {
			return state, rep, err
		}
		if state.Stopped || !state.TrialPassed {
			return state, rep, nil // the trial waits for the next piece
		}
		// The sample is already done; the search proper starts after it.
		state.Step = r.trialSize()
	}

	// Run the search from the saved step until the piece, the order's end, the
	// window or a stop. ownErrs counts consecutive own-side errors.
	ownErrs := 0
	reserved := state.Step // places up to here are on disk as done
	for i := state.Step; i < len(r.attemptSeq); i++ {
		if err := ctx.Err(); err != nil {
			rep.NotRun = len(r.attemptSeq) - i
			return state, rep, err
		}
		now := r.o.Clock.Now()
		if !now.Before(deadline) {
			rep.NotRun = len(r.attemptSeq) - i
			return state, rep, nil // piece over: save and let due scans go first
		}
		if !r.o.NotAfter.IsZero() && !now.Before(r.o.NotAfter) {
			rep.Expired = true
			rep.NotRun = len(r.attemptSeq) - i
			return state, rep, nil
		}
		if !r.o.Policy.InWindow(now) {
			// The window closed: stop, keep the position, go on when it opens.
			rep.NotRun = len(r.attemptSeq) - i
			return state, rep, nil
		}
		if h.Due(now, HealthInterval) {
			stop, err := r.healthTick(ctx, h, &state, &rep, now)
			if stop {
				return state, rep, nil
			}
			if err != nil {
				return state, rep, r.stopPiece(&rep, err)
			}
		}
		a := r.attemptSeq[i]
		if r.skip(a, state.SkippedBlocks) {
			state.Step = i + 1 // skipped at once, without waiting
			continue
		}
		if _, seeded := state.Seeded[placeOf(a.addr, a.port)]; seeded {
			// The health check's seeding already made this place's one
			// contact and sent its result: it is never contacted again.
			state.Step = i + 1
			continue
		}
		if r.o.Save != nil && i >= reserved {
			// Write ahead: the position on disk moves past the next places
			// before they are contacted. After a crash they are left out,
			// never contacted a second time.
			ahead := state
			ahead.Step = min(i+ReserveAhead, len(r.attemptSeq))
			if err := r.o.Save(ahead); err != nil {
				return state, rep, err
			}
			reserved = ahead.Step
		}
		out, perr := r.probe(ctx, contactSweep, a.addr, a.port)
		if perr != nil {
			if errors.Is(perr, errExpired) {
				rep.Expired = true
				rep.NotRun = len(r.attemptSeq) - i
				return state, rep, nil
			}
			if errors.Is(perr, runner.ErrOutsideTime) || errors.Is(perr, runner.ErrPaused) {
				rep.NotRun = len(r.attemptSeq) - i
				return state, rep, nil
			}
			if errors.Is(perr, errExcluded) {
				state.Step = i + 1
				continue
			}
			return state, rep, perr
		}
		if out.Refused {
			// A local line forbade the address: nothing was sent.
			rep.Refused++
			state.Step = i + 1
			continue
		}
		if out.OwnError {
			state.countAttempt(a.addr, a.port, out, r.o.Clock.Now())
			ownErrs++
			rep.OwnErrors++
			if ownErrs >= OwnErrorLimit {
				rep.Stopped = true
				rep.Text = ownErrorText
				state.stop(StopCannotReachNetwork)
				rep.NotRun = len(r.attemptSeq) - i - 1
				return state, rep, nil
			}
			state.Step = i + 1
			continue
		}
		ownErrs = 0
		state.StartsWithoutProgress = 0
		state.countAttempt(a.addr, a.port, out, r.o.Clock.Now())
		rep.Attempts++
		rep.Outcomes[out.Outcome]++
		if out.Outcome != "" {
			if err := r.o.Emit(observation(a.addr, a.port, r.o.Clock.Now(), out)); err != nil {
				return state, rep, err
			}
		}
		// A certificate or a reached server answers the health check and joins
		// the pool; a refused connection is silent for the health check.
		if out.responded() {
			if out.Outcome == submit.OutcomeCertSeen {
				r.noteEndpoint(&state, a.addr, a.port)
			}
			h.AddAnswered(a.addr, a.port)
		}
		state.Step = i + 1
	}
	// The search finished: every (port, address) place was attempted. Judge
	// its blocks against their baselines, then delete the secret so the
	// search is over and the next one can start.
	state.judgeBlocks(r.o.LeftOut)
	state.Secret = [32]byte{}
	if state.Totals != nil {
		state.Totals.Ended = r.o.Clock.Now()
	}
	return state, rep, nil
}

// runTrial advances the trial: it probes the 1 % sample, waits 10 minutes, then
// re-contacts every address that answered and marks the ones that are silent
// twice 30 to 60 seconds apart. It sets TrialPassed when the trial is over, or
// Stopped when the stop rule fires.
func (r *Runner) runTrial(ctx context.Context, state *State, rep *Report, deadline time.Time) error {
	r.st = state // the probe rule reads it
	now := r.o.Clock.Now()
	if state.TrialWaitUntil.IsZero() {
		// Phase 1: probe the 1 % sample and record who answered, from the saved
		// place, so a trial longer than one piece goes on where it left off.
		n := r.trialSize()
		ownErrs := 0
		reserved := state.TrialStep // places up to here are on disk as done
		for i := state.TrialStep; i < n; i++ {
			if err := ctx.Err(); err != nil {
				state.TrialStep = i
				return err
			}
			if !r.o.Clock.Now().Before(deadline) || (!r.o.NotAfter.IsZero() && !r.o.Clock.Now().Before(r.o.NotAfter)) {
				state.TrialStep = i
				return nil // the trial waits for the next piece
			}
			if !r.o.Policy.InWindow(r.o.Clock.Now()) {
				state.TrialStep = i
				return nil // the window closed; the trial waits
			}
			a := r.attemptSeq[i]
			if r.skip(a, state.SkippedBlocks) {
				state.TrialStep = i + 1
				continue
			}
			if seen, seeded := state.Seeded[placeOf(a.addr, a.port)]; seeded {
				// The seeding made this place's one contact: its result stands
				// for the trial, and the place is not contacted again.
				state.TrialStep = i + 1
				if (ProbeOutcome{Outcome: seen}).answered() {
					state.TrialAnswered = append(state.TrialAnswered, a.addr)
				}
				continue
			}
			if r.o.Save != nil && i >= reserved {
				// Write ahead, as in the sweep: the trial position on disk moves
				// past the next places before they are contacted, so a crash
				// leaves them out and never contacts one a second time.
				ahead := *state
				ahead.TrialStep = min(i+ReserveAhead, n)
				if err := r.o.Save(ahead); err != nil {
					return err
				}
				reserved = ahead.TrialStep
			}
			out, perr := r.probe(ctx, contactSweep, a.addr, a.port)
			if perr != nil {
				return perr
			}
			state.TrialStep = i + 1
			if out.Refused {
				rep.Refused++
				continue
			}
			if out.OwnError {
				// Own errors are not silence. Twenty in a row, or more than half
				// of the trial's attempts, stop the search.
				state.countAttempt(a.addr, a.port, out, r.o.Clock.Now())
				ownErrs++
				rep.OwnErrors++
				if ownErrs >= OwnErrorLimit || ownErrs*2 > n {
					state.stop(StopCannotReachNetwork)
					rep.Stopped = true
					rep.Text = ownErrorText
					return nil
				}
				continue
			}
			ownErrs = 0
			state.StartsWithoutProgress = 0
			state.countAttempt(a.addr, a.port, out, r.o.Clock.Now())
			rep.Attempts++
			rep.Outcomes[out.Outcome]++
			if out.Outcome != "" {
				if err := r.o.Emit(observation(a.addr, a.port, r.o.Clock.Now(), out)); err != nil {
					return err
				}
			}
			if out.answered() {
				state.TrialAnswered = append(state.TrialAnswered, a.addr)
			}
		}
		state.TrialStep = 0
		state.TrialAnsweredTotal = len(state.TrialAnswered)
		state.TrialSilent = map[netip.Addr]time.Time{}
		state.TrialWaitUntil = r.o.Clock.Now().Add(TrialWait)
		return nil
	}

	if now.Before(state.TrialWaitUntil) {
		return nil // still within the 10-minute wait
	}

	// Phase 2: re-contact the addresses that answered, and mark those silent
	// twice at least 30 seconds apart.
	remaining := state.TrialAnswered[:0]
	reservedLook := map[netip.Addr]bool{}
	for idx, a := range state.TrialAnswered {
		if r.excluded(a, r.ports[0]) {
			continue // taken out of the order: never contacted again
		}
		if !r.o.Clock.Now().Before(deadline) || (!r.o.NotAfter.IsZero() && !r.o.Clock.Now().Before(r.o.NotAfter)) {
			remaining = append(remaining, a)
			continue
		}
		at := r.o.Clock.Now()
		if last, looked := state.TrialLooked[a]; looked && at.Sub(last) < SilenceMin {
			remaining = append(remaining, a) // at most one look per interval
			continue
		}
		if r.o.Save != nil && !reservedLook[a] {
			if err := r.reserveLooks(state, remaining, idx, at, reservedLook); err != nil {
				return err
			}
		}
		out, perr := r.probe(ctx, contactTrialLook, a, r.ports[0])
		if perr != nil {
			return perr
		}
		state.StartsWithoutProgress = 0
		if out.OwnError || out.Refused {
			rep.OwnErrors++ // an own error is not a silence
			state.TrialOwnErrors++
			if state.TrialOwnErrors >= OwnErrorLimit {
				state.stop(StopCannotReachNetwork)
				rep.Stopped = true
				rep.Text = ownErrorText
				return nil
			}
			remaining = append(remaining, a)
			continue
		}
		state.TrialOwnErrors = 0
		if out.answered() {
			delete(state.TrialSilent, a)
			continue
		}
		if _, pending := state.TrialSilent[a]; pending {
			// The second silence, at least SilenceMin after the first: the
			// address failed the trial.
			delete(state.TrialSilent, a)
			state.TrialFailed = append(state.TrialFailed, a)
			continue
		}
		state.TrialSilent[a] = at
		remaining = append(remaining, a)
	}
	state.TrialAnswered = remaining

	if len(state.TrialAnswered) > 0 {
		return nil // still some addresses to re-contact
	}
	// Every address that answered has been re-contacted: apply the stop rule.
	return r.finishTrial(state, rep)
}

// reserveLooks writes the second looks ahead: before the look at
// state.TrialAnswered[idx], the position on disk already holds that look, and
// the next ones up to ReserveAhead, as made at time at. After a crash those
// addresses wait a full SilenceMin again, so none is looked at twice within
// one interval. remaining holds the addresses before idx that stay in the
// trial; the copy on disk lists them and every address from idx on.
func (r *Runner) reserveLooks(state *State, remaining []netip.Addr, idx int, at time.Time, reserved map[netip.Addr]bool) error {
	ahead := *state
	ahead.TrialAnswered = append(slices.Clone(remaining), state.TrialAnswered[idx:]...)
	ahead.TrialLooked = maps.Clone(state.TrialLooked)
	if ahead.TrialLooked == nil {
		ahead.TrialLooked = map[netip.Addr]time.Time{}
	}
	ahead.TrialSilent = maps.Clone(state.TrialSilent)
	marked := 0
	for _, b := range state.TrialAnswered[idx:] {
		if marked == ReserveAhead {
			break
		}
		if last, looked := state.TrialLooked[b]; looked && at.Sub(last) < SilenceMin {
			continue
		}
		ahead.TrialLooked[b] = at
		reserved[b] = true
		marked++
	}
	return r.o.Save(ahead)
}

// finishTrial applies the trial's stop rule: with up to 20 answering addresses
// one silent one stops the search; above 20 it stops when more than one in
// twenty is silent, and otherwise skips the blocks of the silent ones.
func (r *Runner) finishTrial(state *State, rep *Report) error {
	total := state.TrialAnsweredTotal
	silent := len(state.TrialFailed)
	stop := false
	if total <= 20 {
		stop = silent >= 1
	} else {
		stop = silent*20 > total
	}
	if stop {
		state.stop(StopTrialCheck)
		rep.Stopped = true
		return nil
	}
	for _, a := range state.TrialFailed {
		p := NetworkOf(a)
		state.SkippedBlocks = addBlock(state.SkippedBlocks, p)
		if state.SkippedAt == nil {
			state.SkippedAt = map[netip.Prefix]time.Time{}
		}
		state.SkippedAt[p] = r.o.Clock.Now()
	}
	state.TrialPassed = true
	state.TrialAnswered = nil
	state.TrialFailed = nil
	state.TrialSilent = nil
	state.TrialWaitUntil = time.Time{}
	state.TrialAnsweredTotal = 0
	state.TrialOwnErrors = 0
	return nil
}

// seedHealth asks the candidates once at the start of a search: those that
// respond form the pool; a silent candidate is not a failure. It reports
// whether the search must stop (at least two candidates on different devices
// and none answered) and, as its error, a pacing or shutdown error that ends
// the piece without a decision.
func (r *Runner) seedHealth(ctx context.Context, h *Health, state *State, rep *Report, now time.Time) (bool, error) {
	r.st, r.h = state, h // the probe rule reads them
	if len(r.o.HealthCandidates) == 0 {
		h.MarkChecked(now)
		rep.Text = noCandidatesText
		return false, nil
	}
	cands := spreadEndpoints(r.o.HealthCandidates)
	if len(cands) > MaxPool {
		cands = cands[:MaxPool]
	}
	if r.o.Save != nil {
		// Write ahead: the position on disk marks every candidate about to be
		// asked as seeded (with no result yet) before the first contact. After a
		// crash those places are left out, never contacted a second time.
		ahead := *state
		ahead.Seeded = maps.Clone(state.Seeded)
		if ahead.Seeded == nil {
			ahead.Seeded = map[netip.AddrPort]string{}
		}
		for _, e := range cands {
			if _, done := state.Seeded[placeOf(e.Addr, e.Port)]; !done && r.Contactable(e.Addr, e.Port) {
				ahead.Seeded[placeOf(e.Addr, e.Port)] = ""
			}
		}
		if err := r.o.Save(ahead); err != nil {
			return false, err
		}
	}
	answered := 0
	ownErr := false
	devices := map[netip.Addr]bool{}
	for _, e := range cands {
		if !r.Contactable(e.Addr, e.Port) {
			continue // not in the current order, or taken out: never contacted
		}
		if _, done := state.Seeded[placeOf(e.Addr, e.Port)]; done {
			continue // already asked in this search (or reserved before a crash)
		}
		devices[e.Addr] = true
		out, err := r.probe(ctx, contactSeed, e.Addr, e.Port)
		if err != nil {
			return false, err
		}
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if out.OwnError || out.Refused {
			rep.OwnErrors++
			ownErr = true
			continue
		}
		if err := r.sendSeeded(rep, e, out); err != nil {
			return false, err
		}
		if out.responded() {
			h.Seed(e.Addr, e.Port)
			answered++
		}
	}
	h.MarkChecked(now)
	// At least two candidates on different devices and none answered stops the
	// search; two ports of one device are one device. An own error is not a
	// silence, so it keeps the search from stopping.
	if !ownErr && len(devices) >= 2 && answered == 0 {
		state.stop(StopNoKnownServer)
		rep.Stopped = true
		rep.Text = noKnownServersText
		return true, nil
	}
	return false, nil
}

// reaskPool asks the pool once after a break of more than an hour, like the
// candidates: silent addresses leave it and are not a failure. It reports
// whether the search must stop (half or more of at least four, or all of two or
// three, silent) and, as its error, a pacing or shutdown error that ends the
// piece without a decision.
func (r *Runner) reaskPool(ctx context.Context, h *Health, state *State, rep *Report, now time.Time) (bool, error) {
	r.st, r.h = state, h // the probe rule reads them
	pool := h.Pool()
	if len(pool) == 0 {
		h.MarkChecked(now)
		return false, nil
	}
	silent := 0
	for _, a := range pool {
		port := r.healthPort(h, a)
		if r.excluded(a, port) {
			h.Remove(a) // taken out of the order: leaves the pool, not a failure
			continue
		}
		if port == 0 {
			h.Remove(a)
			silent++
			continue
		}
		out, err := r.probe(ctx, contactHealth, a, port)
		if err != nil {
			return false, err
		}
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if out.OwnError || out.Refused {
			rep.OwnErrors++ // an own error is not a silence
			continue
		}
		if !out.responded() {
			h.Remove(a)
			silent++
		} else {
			h.NoteAnswer(a, port)
		}
	}
	h.MarkChecked(now)
	if len(pool) >= 2 && len(pool) <= 3 && silent == len(pool) {
		state.stop(StopHealthCheck)
		rep.Stopped = true
		return true, nil
	}
	if len(pool) >= 4 && silent*2 >= len(pool) {
		state.stop(StopHealthCheck)
		rep.Stopped = true
		return true, nil
	}
	return false, nil
}

// healthTick runs one health check: it first re-asks every pool address whose
// first silence is at least SilenceMin old, then asks fresh addresses in turn
// from a rotating start, up to HealthBatch in all. An address that is silent
// twice has every answered port asked, and fails only if all of them are
// silent; its block is then skipped. It reports whether the whole search must
// stop and, as its error, a pacing or shutdown error that ends the piece.
func (r *Runner) healthTick(ctx context.Context, h *Health, state *State, rep *Report, now time.Time) (bool, error) {
	r.st, r.h = state, h // the probe rule reads them
	pool := h.Pool()
	if len(pool) == 0 {
		h.MarkChecked(now)
		return false, nil
	}
	// The second asks come first, whatever the pool size, so the second silence
	// falls within the window and a dead server is noticed.
	for _, a := range pool {
		if !h.inPool(a) {
			continue // its block was skipped above
		}
		prev, pending := h.silent[a]
		if !pending || now.Sub(prev) < SilenceMin {
			continue
		}
		failed, err := r.reask(ctx, h, rep, a, now)
		if err != nil {
			return false, err
		}
		if failed {
			h.Fail(a, now)
			r.skipBlock(h, state, a, now)
		}
	}
	start := r.checks * HealthBatch % len(pool)
	r.checks++
	for i := range min(HealthBatch, len(pool)) {
		a := pool[(start+i)%len(pool)]
		if !h.inPool(a) {
			continue // failed above and left the pool: never asked again
		}
		if _, pending := h.silent[a]; pending {
			continue // already asked for its second silence
		}
		if r.o.SkipAddrs[a] {
			h.Remove(a) // taken out of the order: leaves the pool
			continue
		}
		port := r.healthPort(h, a)
		if port == 0 {
			continue
		}
		h.Ask(a, now)
		out, err := r.probe(ctx, contactHealth, a, port)
		if err != nil {
			return false, err
		}
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if out.OwnError || out.Refused {
			rep.OwnErrors++ // an own error is not a silence
			continue
		}
		if out.responded() {
			h.NoteAnswer(a, port)
			continue
		}
		h.NoteSilent(a, now)
	}
	h.MarkChecked(now)
	if h.Stopped(now) || h.TooManySkips(now) {
		state.stop(StopHealthCheck)
		rep.Stopped = true
		return true, nil
	}
	return false, nil
}

// reask asks a for its second silence: if it is silent again, and every port
// that answered is silent, it reports that the address failed. An own error is
// not a silence.
func (r *Runner) reask(ctx context.Context, h *Health, rep *Report, a netip.Addr, now time.Time) (bool, error) {
	port := r.healthPort(h, a)
	if port == 0 {
		return false, nil
	}
	h.Ask(a, now)
	out, err := r.probe(ctx, contactHealth, a, port)
	if err != nil {
		return false, err
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if out.OwnError || out.Refused {
		rep.OwnErrors++
		return false, nil
	}
	if out.responded() {
		h.NoteAnswer(a, port)
		return false, nil
	}
	// The second silence: fail only if every answered port is silent.
	return r.allSilent(ctx, h, a, port)
}

// allSilent reports whether every other port that answered for a is silent
// now. The port the caller just asked (asked) is not asked again. An own error
// is not a silence: it is not counted against the server.
func (r *Runner) allSilent(ctx context.Context, h *Health, a netip.Addr, asked int) (bool, error) {
	for _, port := range h.AnsweredPorts(a) {
		if port == asked {
			continue // silent a moment ago: one contact per port per check
		}
		if r.o.SkipPorts[port] {
			continue // taken out of the order: never asked
		}
		out, err := r.probe(ctx, contactHealth, a, port)
		if err != nil {
			return false, err
		}
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if out.OwnError || out.Refused {
			return false, nil
		}
		if out.responded() {
			h.NoteAnswer(a, port)
			return false, nil
		}
	}
	return true, nil
}

// skipBlock skips a's block until the next search and takes every pool address
// of the block out of the pool.
func (r *Runner) skipBlock(h *Health, state *State, a netip.Addr, now time.Time) {
	p := NetworkOf(a)
	h.SkipBlock(p, now)
	state.SkippedBlocks = addBlock(state.SkippedBlocks, p)
	if state.SkippedAt == nil {
		state.SkippedAt = map[netip.Prefix]time.Time{}
	}
	state.SkippedAt[p] = now
	for _, x := range h.Pool() {
		if NetworkOf(x) == p {
			h.Remove(x)
		}
	}
}

// healthPort returns one port that answered for a, or the first search port
// when no answered port is recorded (an old position file, or a pool built
// before the ports were saved). A port taken out of the order is never
// returned.
func (r *Runner) healthPort(h *Health, a netip.Addr) int {
	for _, p := range h.AnsweredPorts(a) {
		if !r.o.SkipPorts[p] {
			return p
		}
	}
	for _, p := range r.ports {
		if !r.o.SkipPorts[p] {
			return p
		}
	}
	return 0
}

// noteEndpoint records a certificate-giver among the endpoints, up to
// MaxEndpoints.
func (r *Runner) noteEndpoint(state *State, a netip.Addr, port int) {
	for _, e := range state.Endpoints {
		if e.Addr == a && e.Port == port {
			return
		}
	}
	state.Endpoints = append(state.Endpoints, Endpoint{Addr: a, Port: port})
	if len(state.Endpoints) > MaxEndpoints {
		state.Endpoints = state.Endpoints[len(state.Endpoints)-MaxEndpoints:]
	}
}

// skip reports whether an attempt is out of the order: its address or port is
// no longer searched, or its block was skipped by the health check.
func (r *Runner) skip(a attempt, skipped []netip.Prefix) bool {
	if r.excluded(a.addr, a.port) {
		return true
	}
	for _, p := range skipped {
		if p.Contains(a.addr) {
			return true
		}
	}
	return false
}

// excluded reports whether an address or port was taken out of the order.
func (r *Runner) excluded(a netip.Addr, port int) bool {
	return r.o.SkipAddrs[a] || r.o.SkipPorts[port]
}

// inOrder reports whether addr:port is one of the search's own places.
func (r *Runner) inOrder(a netip.Addr, port int) bool {
	return r.addrs[a] && slices.Contains(r.ports, port)
}

// Contactable reports whether the runner may contact addr:port at all: it is
// one of the search's places and not taken out of the order.
func (r *Runner) Contactable(addr netip.Addr, port int) bool {
	return r.inOrder(addr, port) && !r.excluded(addr, port)
}

// allowed returns the error that forbids contacting addr:port now, or nil when
// the contact is allowed. A taken-out address or port, an ended order, a closed
// window and a pause all forbid it.
func (r *Runner) allowed(addr netip.Addr, port int) error {
	if r.excluded(addr, port) {
		return errExcluded
	}
	if !r.o.NotAfter.IsZero() && !r.o.Clock.Now().Before(r.o.NotAfter) {
		return errExpired
	}
	if !r.o.Policy.InWindow(r.o.Clock.Now()) {
		return runner.ErrOutsideTime
	}
	if r.paused() {
		return runner.ErrPaused
	}
	return nil
}

// stopPiece maps a probe or health-check error to how the piece ends: an ended
// order reports expired and ends the piece, a pause or a closed window ends the
// piece quietly, anything else (a shutdown) is returned to the caller.
func (r *Runner) stopPiece(rep *Report, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errExpired):
		rep.Expired = true
		return nil
	case errors.Is(err, runner.ErrOutsideTime), errors.Is(err, runner.ErrPaused):
		return nil
	default:
		return err
	}
}

// contact names why the search connects: the one contact of a place (the
// sweep and the trial's sample), the seeding of the health check, the health
// check of the pool, and the trial's second look.
type contact int

const (
	contactSweep contact = iota
	contactSeed
	contactHealth
	contactTrialLook
)

// errRecontact refuses a contact that the probe rule does not allow. Range
// search may connect a second time to an address that already answered, only
// for the health check (at most MaxPool addresses) and for the trial's second
// look (at most once per SilenceMin); it never retries an address that did not
// answer. The callers never ask for such a contact; this is the last check.
var errRecontact = errors.New("search: refused, a second contact the probe rule does not allow")

// mayContact applies the probe rule's exception for range search to one
// contact before anything is paced or dialled.
func (r *Runner) mayContact(k contact, a netip.Addr, port int) error {
	if r.st == nil {
		return errRecontact
	}
	switch k {
	case contactSweep, contactSeed:
		// One contact per place in a search: the seeding's contact stands for
		// the sweep's, and a place is seeded at most once.
		if _, ok := r.st.Seeded[placeOf(a, port)]; ok {
			return errRecontact
		}
		if k == contactSeed && len(r.st.Seeded) >= MaxPool {
			return errRecontact
		}
	case contactHealth:
		// Only an address of the pool: it answered in this search, and the
		// pool holds at most MaxPool.
		if r.h == nil || !r.h.inPool(a) || len(r.h.pool) > MaxPool {
			return errRecontact
		}
	case contactTrialLook:
		// Only an address that answered in the trial, at most once per
		// SilenceMin.
		if !slices.Contains(r.st.TrialAnswered, a) {
			return errRecontact
		}
		if last, ok := r.st.TrialLooked[a]; ok && r.o.Clock.Now().Sub(last) < SilenceMin {
			return errRecontact
		}
	default:
		return errRecontact
	}
	return nil
}

// placeOf is the key of one (address, port) place.
func placeOf(a netip.Addr, port int) netip.AddrPort { return netip.AddrPortFrom(a, uint16(port)) } //nolint:gosec // G115: ports are checked to 1..65535

// probe checks that the contact is allowed by the order and by the probe rule,
// paces, books an open connection, probes and releases it. A pacing error (the
// window closed, a pause, the order's end, the context ended) is returned so
// the caller can end the piece and keep its position. A wired search probes
// through the guarded probe, which paces only after the local lines passed.
func (r *Runner) probe(ctx context.Context, k contact, addr netip.Addr, port int) (ProbeOutcome, error) {
	if err := r.allowed(addr, port); err != nil {
		return ProbeOutcome{}, err
	}
	if err := r.mayContact(k, addr, port); err != nil {
		return ProbeOutcome{}, err
	}
	booked := false
	pace := func(ctx context.Context, a netip.Addr) error {
		if r.o.Pacing == nil {
			return nil // only the package's own tests run without a pacer
		}
		if err := r.pace(ctx, a); err != nil {
			return err
		}
		if err := r.o.Pacing.Acquire(ctx, a); err != nil {
			return err
		}
		// The order's end, the window or a pause may have arrived while the
		// probe waited for a slot: check again and give the slot back.
		if err := r.allowed(a, port); err != nil {
			r.o.Pacing.Release(a)
			return err
		}
		booked = true
		return nil
	}
	defer func() {
		if booked {
			r.o.Pacing.Release(addr)
		}
	}()
	if k == contactTrialLook {
		if r.st.TrialLooked == nil {
			r.st.TrialLooked = map[netip.Addr]time.Time{}
		}
		r.st.TrialLooked[addr] = r.o.Clock.Now()
	}
	var out ProbeOutcome
	if r.o.dialer != nil {
		res, err := r.o.dialer.Probe(ctx, addr, port, pace)
		if err != nil {
			return ProbeOutcome{}, err
		}
		out = ProbeOutcome{Outcome: res.Outcome, OwnError: res.OwnError, Refused: res.Refused, Chain: res.Chain, TLS: res.TLS}
	} else {
		if err := pace(ctx, addr); err != nil {
			return ProbeOutcome{}, err
		}
		out = r.o.Probe(ctx, addr, port)
	}
	r.noteSilence(addr, out)
	if k == contactSeed && out.Outcome != "" && !out.OwnError && !out.Refused {
		if r.st.Seeded == nil {
			r.st.Seeded = map[netip.AddrPort]string{}
		}
		r.st.Seeded[placeOf(addr, port)] = out.Outcome
	}
	return out, nil
}

// pace waits for the start of a connection to a. While the health check has
// no address to ask (no candidates were given, none answered, or none lies in
// the current order, S-R1) the search backs off on silence like an ordinary
// scan: each timeout in a row in a's network doubles that network's interval.
// With addresses in the pool, the check stops a search that meets silence
// instead.
func (r *Runner) pace(ctx context.Context, a netip.Addr) error {
	if r.h == nil || len(r.h.pool) == 0 {
		return r.o.Pacing.WaitBackedOff(ctx, r.o.Policy, r.totalRate, r.paused, a, r.silences[runner.NetworkOf(a)])
	}
	return r.o.Pacing.Wait(ctx, r.o.Policy, r.totalRate, r.paused, a)
}

// noteSilence counts timeouts in a row per network for the back-off: a
// timeout adds one, any other answer from the network resets it. Own errors
// and local refusals are not the network's and change nothing.
func (r *Runner) noteSilence(a netip.Addr, out ProbeOutcome) {
	if out.OwnError || out.Refused || out.Outcome == "" {
		return
	}
	if r.silences == nil {
		r.silences = map[netip.Prefix]int{}
	}
	if out.Outcome == submit.OutcomeTimeout {
		r.silences[runner.NetworkOf(a)]++
	} else {
		delete(r.silences, runner.NetworkOf(a))
	}
}

// sendSeeded sends the result of a seeding contact as the place's one result,
// when the place is part of this search, and counts it.
func (r *Runner) sendSeeded(rep *Report, e Endpoint, out ProbeOutcome) error {
	if !r.addrs[e.Addr] || !slices.Contains(r.ports, e.Port) || out.Outcome == "" {
		return nil
	}
	r.st.countAttempt(e.Addr, e.Port, out, r.o.Clock.Now())
	rep.Attempts++
	rep.Outcomes[out.Outcome]++
	return r.o.Emit(observation(e.Addr, e.Port, r.o.Clock.Now(), out))
}

// Continue lets a stopped search go on without repeating the check that
// stopped it: it clears the stopped flag, the starts-without-progress count and
// the recent skips, so the own-side error counts and the "three blocks" count
// start again at zero on the next run. Skipped blocks stay skipped until the
// next search.
func Continue(state *State) {
	state.Stopped = false
	state.StopReason = ""
	state.StartsWithoutProgress = 0
	state.SkippedAt = nil
	// The trial's stop rule must not fire again at once: drop the failures it
	// already counted.
	state.TrialFailed = nil
	state.TrialSilent = nil
	state.TrialAnsweredTotal = 0
	state.TrialOwnErrors = 0
}

// observation builds the observation of one search attempt. It carries only
// totals-relevant fields and the served chain, never the secret or the
// position.
func observation(addr netip.Addr, port int, at time.Time, out ProbeOutcome) submit.Observation {
	o := submit.Observation{
		Target:     submit.Target{Kind: submit.KindHostPortSNI, Host: addr.String(), Port: port},
		Method:     submit.MethodProbe,
		ObservedAt: at.UTC(),
		Outcome:    out.Outcome,
		Origin:     submit.OriginSearch,
	}
	if out.Outcome == submit.OutcomeCertSeen {
		o.ServedChain = out.Chain
		o.TLS = out.TLS
		if o.TLS == nil {
			o.TLS = &submit.TLSParams{Protocol: "tls", Plugin: "probe"}
		}
	}
	return o
}

// addBlock adds a block to a list of skipped blocks, once.
func addBlock(blocks []netip.Prefix, p netip.Prefix) []netip.Prefix {
	for _, b := range blocks {
		if b == p {
			return blocks
		}
	}
	return append(blocks, p)
}

// spreadEndpoints orders endpoints round-robin by their /24 block, so the
// first MaxPool of them cover many blocks, not one.
func spreadEndpoints(es []Endpoint) []Endpoint {
	byBlock := map[netip.Prefix][]Endpoint{}
	for _, e := range es {
		p := NetworkOf(e.Addr)
		byBlock[p] = append(byBlock[p], e)
	}
	blocks := slices.Collect(maps.Keys(byBlock))
	slices.SortFunc(blocks, func(x, y netip.Prefix) int { return x.Addr().Compare(y.Addr()) })
	out := make([]Endpoint, 0, len(es))
	for round := 0; ; round++ {
		added := false
		for _, b := range blocks {
			if round < len(byBlock[b]) {
				out = append(out, byBlock[b][round])
				added = true
			}
		}
		if !added {
			break
		}
	}
	return out
}
