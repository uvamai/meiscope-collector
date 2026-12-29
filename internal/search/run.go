package search

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"net/netip"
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
	// OwnErrorLimit is how many own-side errors in a row stop the search.
	OwnErrorLimit = 20
	// HealthInterval is how often the health check asks the pool.
	HealthInterval = time.Minute
	// HealthBatch is how many pool addresses the health check asks in turn.
	HealthBatch = 6
	// SilenceMin and SilenceMax bound the two silences that mark a failure.
	SilenceMin = 30 * time.Second
	SilenceMax = 60 * time.Second
)

// ownErrorText is printed when the collector's own side fails, as the extract
// fixes.
const ownErrorText = "Your collector cannot reach this network. Check routing and firewall."

// ErrStoppedUntilContinued reports that a search stopped until a person
// continues it.
var ErrStoppedUntilContinued = errors.New("search stopped until a person continues it")

// ProbeOutcome is what one probe attempt found. Outcome is a submit.Outcome*
// value ("" means nothing to report); OwnError reports a failure on the
// collector's own side (no route, no free sockets or addresses, not permitted),
// counted apart from "no answer". A refused connection counts as an answer.
type ProbeOutcome struct {
	Outcome  string
	OwnError bool
	Chain    [][]byte // the served chain, when a certificate was seen
}

// answered reports whether the outcome is an answer at all: a certificate, a
// reached server or a refused connection. Only a timeout or an own-side error
// is not an answer.
func (p ProbeOutcome) answered() bool {
	switch p.Outcome {
	case submit.OutcomeCertSeen, submit.OutcomeReached, submit.OutcomeRefused:
		return true
	}
	return false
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
	HealthCandidates []netip.Addr // known servers to seed the health check, at most 50

	// SkipAddrs and SkipPorts are addresses and ports taken out of the order;
	// the search goes on without them, in the same order.
	SkipAddrs map[netip.Addr]bool
	SkipPorts map[int]bool
}

// Runner runs one search, piece by piece. The later job wires it to the
// schedule; a search order is still refused at verification.
type Runner struct {
	o          Options
	ports      []int
	totalRate  float64
	attemptSeq []attempt // the flattened (port, address) order
}

// attempt is one (port, address) place in the random order.
type attempt struct {
	port int
	addr netip.Addr
}

// NewRunner builds the runner over the search's addresses (in random order) and
// ports. The same order is used for every port.
func NewRunner(o Options, secret [32]byte, addrs []netip.Addr, ports []int) *Runner {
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
	return &Runner{o: o, ports: ports, totalRate: float64(o.MaxPerSecond), attemptSeq: seq}
}

// Report summarises one run of a search.
type Report struct {
	Planned   int
	Attempts  int
	Outcomes  map[string]int
	NotRun    int
	OwnErrors int
	Stopped   bool // stopped until a person continues
	Expired   bool // the order's own end time passed
}

// Run runs one piece of the search from the saved position: the 1 % trial
// first (once), then the random order port by port, paced by the shared pacer.
// It stops early when the piece time, the order's end time or an own-side
// failure is reached, and returns the updated state (the caller saves it).
func (r *Runner) Run(ctx context.Context, state State) (ret State, rep Report, err error) {
	rep = Report{Planned: len(r.attemptSeq), Outcomes: map[string]int{}}
	defer func() {
		if r.o.Logger != nil {
			// The log holds totals only: never an address, the secret or the
			// position.
			r.o.Logger.InfoContext(ctx, "search piece finished",
				"planned", rep.Planned, "attempts", rep.Attempts, "not_run", rep.NotRun,
				"own_errors", rep.OwnErrors, "outcomes", rep.Outcomes,
				"stopped", rep.Stopped, "expired", rep.Expired)
		}
	}()
	deadline := r.o.Clock.Now().Add(Piece)

	if !state.TrialPassed {
		if err := r.runTrial(ctx, &state, &rep, deadline); err != nil {
			return state, rep, err
		}
		if state.TrialPassed {
			state.Step = 0 // the trial is a sample; the search proper starts over
		}
	}

	// Run the search from the saved step until the piece, the order's end or a
	// stop. ownErrs counts consecutive own-side errors.
	ownErrs := 0
	for i := state.Step; i < len(r.attemptSeq); i++ {
		if err := ctx.Err(); err != nil {
			rep.NotRun = len(r.attemptSeq) - i
			return state, rep, err
		}
		if !r.o.Clock.Now().Before(deadline) {
			rep.NotRun = len(r.attemptSeq) - i
			return state, rep, nil // piece over: save and let due scans go first
		}
		if !r.o.NotAfter.IsZero() && !r.o.Clock.Now().Before(r.o.NotAfter) {
			rep.Expired = true
			rep.NotRun = len(r.attemptSeq) - i
			return state, rep, nil
		}
		a := r.attemptSeq[i]
		if r.skip(a) {
			state.Step = i + 1 // skipped at once, without waiting
			continue
		}
		out := r.probe(ctx, a.addr, a.port)
		if out.OwnError {
			ownErrs++
			rep.OwnErrors++
			if ownErrs >= OwnErrorLimit {
				rep.Stopped = true
				state.Stopped = true
				rep.NotRun = len(r.attemptSeq) - i - 1
				return state, rep, nil
			}
			state.Step = i + 1
			continue
		}
		ownErrs = 0
		rep.Attempts++
		rep.Outcomes[out.Outcome]++
		if out.Outcome != "" {
			if err := r.o.Emit(observation(a.addr, a.port, r.o.Clock.Now(), out.Outcome, out.Chain)); err != nil {
				return state, rep, err
			}
		}
		state.Step = i + 1
	}
	return state, rep, nil
}

// runTrial runs the first 1 % of the random order as a sample, then checks its
// own-side failures. A trial where half or more of the attempts were own-side
// errors stops the search with the printed text.
func (r *Runner) runTrial(ctx context.Context, state *State, rep *Report, deadline time.Time) error {
	n := int(math.Ceil(float64(len(r.attemptSeq)) * TrialPercent / 100))
	n = min(max(n, 1), len(r.attemptSeq))
	ownErrs := 0
	for i := range n {
		if !r.o.Clock.Now().Before(deadline) || (!r.o.NotAfter.IsZero() && !r.o.Clock.Now().Before(r.o.NotAfter)) {
			return nil // the trial waits for the next piece
		}
		a := r.attemptSeq[i]
		if r.skip(a) {
			continue
		}
		out := r.probe(ctx, a.addr, a.port)
		if out.OwnError {
			ownErrs++
			rep.OwnErrors++
			continue
		}
		rep.Attempts++
		rep.Outcomes[out.Outcome]++
		if out.Outcome != "" {
			if err := r.o.Emit(observation(a.addr, a.port, r.o.Clock.Now(), out.Outcome, out.Chain)); err != nil {
				return err
			}
		}
	}
	if ownErrs > 0 && ownErrs*2 >= n {
		state.Stopped = true
		rep.Stopped = true
	}
	state.TrialPassed = true
	return nil
}

// skip reports whether an attempt was taken out of the order (its address or
// port is no longer searched).
func (r *Runner) skip(a attempt) bool {
	return r.o.SkipAddrs[a.addr] || r.o.SkipPorts[a.port]
}

// probe paces, books an open connection, probes and releases it.
func (r *Runner) probe(ctx context.Context, addr netip.Addr, port int) ProbeOutcome {
	if r.o.Pacing != nil {
		if err := r.o.Pacing.Wait(ctx, r.o.Policy, r.totalRate, func() bool { return false }, addr); err != nil {
			return ProbeOutcome{}
		}
		if err := r.o.Pacing.Acquire(ctx, addr); err != nil {
			return ProbeOutcome{}
		}
		out := r.o.Probe(ctx, addr, port)
		r.o.Pacing.Release(addr)
		return out
	}
	return r.o.Probe(ctx, addr, port)
}

// Continue lets a stopped search go on without repeating the check that
// stopped it: it clears the stopped flag and the own-side error counts start
// again at zero on the next run.
func Continue(state *State) {
	state.Stopped = false
	state.StartsWithoutProgress = 0
}

// observation builds the observation of one search attempt. It carries only
// totals-relevant fields and the served chain, never the secret or the
// position.
func observation(addr netip.Addr, port int, at time.Time, outcome string, chain [][]byte) submit.Observation {
	o := submit.Observation{
		Target:     submit.Target{Kind: submit.KindHostPortSNI, Host: addr.String(), Port: port},
		Method:     submit.MethodProbe,
		ObservedAt: at.UTC(),
		Outcome:    outcome,
	}
	if outcome == submit.OutcomeCertSeen {
		o.ServedChain = chain
		o.TLS = &submit.TLSParams{Protocol: "tls", Plugin: "probe"}
	}
	return o
}
