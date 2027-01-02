package search

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"slices"
	"time"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
)

// State is the search position on disk: one per collector, at
// <state>/search.json, mode 0600. It holds everything a search needs to go on
// after a restart, a pause or a closed window, and to refuse a new order that
// gets around the interval or the trial. Nothing in it is ever logged, sent or
// shown on /status; the secret and the step stay on the collector.
type State struct {
	// Ranges and Ports are the job the order was built from (canonical CIDRs
	// and ports), the fingerprint that says whether a later order is the same
	// job or a new one.
	Ranges []netip.Prefix `json:"ranges"`
	Ports  []int          `json:"ports"`

	// Addresses is the original set of addresses the order was built from.
	// The order is always calculated from this set, so addresses or ports
	// taken out are skipped at once and the rest keeps its order.
	Addresses []netip.Addr `json:"addresses"`

	// Secret is the random-order secret; it is deleted when the search ends.
	Secret [32]byte `json:"secret"` //nolint:gosec // G117: kept on purpose in the 0600 position file and deleted when the search ends

	// Step is the position: the number of (port, address) attempts already
	// made. Only attempts really made move it.
	Step int `json:"step"`

	// LastStart is when the last search started; the next search may not
	// start before it is at least a day old.
	LastStart time.Time `json:"last_start"`

	// OrderID is the id of the search order this search belongs to. A new
	// order is refused only while this order is still running; when it has
	// been replaced or expired, a new search may start after the interval.
	OrderID string `json:"order_id,omitempty"`

	// TrialPassed records that the 1 % trial passed, so a later piece does
	// not run it again.
	TrialPassed bool `json:"trial_passed"`

	// TrialAnswered are the addresses that answered in the trial (a refused
	// connection counts as an answer); they are contacted again after the
	// 10-minute wait.
	TrialAnswered []netip.Addr `json:"trial_answered,omitempty"`

	// TrialAnsweredTotal is how many addresses answered in the trial, the
	// number the stop rule of the re-contact is measured against.
	TrialAnsweredTotal int `json:"trial_answered_total,omitempty"`

	// TrialFailed are the addresses that were silent twice during the
	// re-contact; they failed the trial.
	TrialFailed []netip.Addr `json:"trial_failed,omitempty"`

	// TrialWaitUntil is when the 10-minute wait after the trial ends; the zero
	// value means no wait is pending.
	TrialWaitUntil time.Time `json:"trial_wait_until,omitempty"`

	// TrialSilent holds, per re-contacted address, the time of its first
	// silence; a second silence 30 to 60 seconds later makes it silent.
	TrialSilent map[netip.Addr]time.Time `json:"trial_silent,omitempty"`

	// TrialStep is how many of the trial's sample places have been probed, so
	// a trial longer than one piece goes on where it left off.
	TrialStep int `json:"trial_step,omitempty"`

	// TrialOwnErrors counts the own-side errors of the re-contact in a row; it
	// survives a piece boundary so twenty in a row stop the search.
	TrialOwnErrors int `json:"trial_own_errors,omitempty"`

	// HealthLastCheck is when the health check last ran; the zero value means
	// it has not run yet, so the candidates must be asked first.
	HealthLastCheck time.Time `json:"health_last_check,omitempty"`

	// SkippedAt holds, per skipped block, when it was skipped, so the rule
	// that three blocks within 10 minutes stop the search survives a restart.
	SkippedAt map[netip.Prefix]time.Time `json:"skipped_at,omitempty"`

	// SkippedBlocks are the /24 blocks skipped until the next search (their
	// health check failed). They stay skipped whatever a person does short of
	// a new search.
	SkippedBlocks []netip.Prefix `json:"skipped_blocks,omitempty"`

	// Stopped means the search stopped until a person continues it; it does
	// not start again by itself at the next interval.
	Stopped bool `json:"stopped"`

	// StopReason says why the search stopped, in the contract's words
	// (SearchReport.stop_reason); it is cleared when a person continues.
	StopReason string `json:"stop_reason,omitempty"`

	// StartsWithoutProgress counts consecutive starts that made no attempt.
	// Three of them stop the search until a person continues it.
	StartsWithoutProgress int `json:"starts_without_progress"`

	// Pool is the health-check pool: at most 50 addresses that have answered
	// in this search, spread over the blocks.
	Pool []netip.Addr `json:"pool,omitempty"`

	// PoolPorts holds, per pool address, the ports at which it answered, so a
	// restart still asks the pool on a real port.
	PoolPorts map[netip.Addr][]int `json:"pool_ports,omitempty"`

	// Endpoints are the endpoints found earlier, with the names on their
	// certificates. An endpoint stays until its address or port is no longer
	// searched.
	Endpoints []Endpoint `json:"endpoints,omitempty"`

	// Baselines holds, per /24 block, the addresses that gave a certificate
	// in the block's last good search.
	Baselines map[netip.Prefix][]netip.Addr `json:"baselines,omitempty"`

	// Blocks counts the /24 blocks of this search by the judge at its finish
	// (judgeBlocks); nil until the search finished.
	Blocks *BlockCounts `json:"blocks,omitempty"`

	// Seeded holds the places the health check's seeding contacted in this
	// search, with their outcome (at most MaxPool). That contact is the
	// place's one contact: the trial and the sweep use its result and never
	// contact the place again.
	Seeded map[netip.AddrPort]string `json:"seeded,omitempty"`

	// TrialLooked holds, per address of the trial's second look, when it was
	// last looked at: at most one look per SilenceMin.
	TrialLooked map[netip.Addr]time.Time `json:"trial_looked,omitempty"`

	// Totals are this search's results per range, for the health report. A
	// new search starts without them.
	Totals *Totals `json:"totals,omitempty"`

	// Finished is the report of the last finished search (KeepFinished). A
	// new search keeps it until it finishes itself.
	Finished *FinishedSearch `json:"finished,omitempty"`

	// index and known are lookups built from Addresses and Endpoints when
	// first needed; they are never saved.
	index map[netip.Addr]int
	known map[netip.AddrPort]bool
}

// Endpoint is one endpoint found earlier: an address, a port and the names its
// certificate carried.
type Endpoint struct {
	Addr  netip.Addr `json:"addr"`
	Port  int        `json:"port"`
	Names []string   `json:"names,omitempty"`
}

// The maximum sizes a search is held to.
const (
	// MaxPool is how many addresses the health-check pool may hold.
	MaxPool = 50
	// MaxEndpoints is how many endpoints the position keeps; beyond it the
	// one silent for the longest time goes first.
	MaxEndpoints = 65536

	// MinInterval is the least time between two searches, counted for the
	// collector. It matches the scope's own search-interval floor.
	MinInterval = 24 * time.Hour
)

var (
	// ErrMissing means the position file is not there: a search starts from
	// the beginning, with a new trial.
	ErrMissing = errors.New("search position file is missing")
	// ErrDamaged means the position file is there but cannot be read: the
	// search stays stopped until a person continues it, because the file may
	// have held a stop.
	ErrDamaged = errors.New("search position file is damaged")
	// ErrSearchRunning means a different search order is still active; only
	// one search runs per collector, so the new order is refused.
	ErrSearchRunning = errors.New("a search is already running")
	// ErrIntervalNotPassed means the next search may not start within a day of
	// the last one.
	ErrIntervalNotPassed = errors.New("the next search may not start within a day of the last one")
)

// MaxPositionFile is the largest search.json read. The biggest order
// (65 536 addresses, about 17 bytes each in the file) with its trial, pool
// and seeding lists stays near 1.5 MiB; anything far above that is not a
// position this collector wrote.
const MaxPositionFile = 8 << 20

// Load reads the position file at path. A missing file is ErrMissing; a file
// that cannot be read or parsed is ErrDamaged, and errors never contain any of
// the content.
func Load(path string) (State, error) {
	b, err := fsutil.ReadFileCapped(path, MaxPositionFile)
	if errors.Is(err, fs.ErrNotExist) {
		return State{}, ErrMissing
	}
	if err != nil {
		return State{}, fmt.Errorf("%w: %v", ErrDamaged, err)
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		// The parse error names the values that would not parse (an address,
		// a time), so it is not returned: errors must never hold content.
		return State{}, fmt.Errorf("%w: the file is not a valid search position", ErrDamaged)
	}
	return s, nil
}

// saveFileAtomic is fsutil.WriteFileAtomic; a seam for the test, which injects
// a disk failure that cannot be provoked portably otherwise.
var saveFileAtomic = fsutil.WriteFileAtomic

// Save writes the state atomically, mode 0600, so a crash leaves either the
// old or the new state, never a torn one.
func (s State) Save(path string) error {
	b, err := json.Marshal(s) //nolint:gosec // G117: the secret is stored on purpose, 0600, deleted at the end of the search
	if err != nil {
		return err
	}
	return saveFileAtomic(path, b)
}

// Continue reports whether the arriving job (ranges, ports) is the same job as
// the saved one. The job is the same when nothing was added: every arriving
// range lies inside a saved range and every arriving port is a saved port.
// Addresses or ports taken out keep the search going on the original order;
// the removed ones are skipped at once.
func (s State) Continue(ranges []netip.Prefix, ports []int) bool {
	for _, p := range ranges {
		if !withinAny(p, s.Ranges) {
			return false
		}
	}
	for _, p := range ports {
		if !slices.Contains(s.Ports, p) {
			return false
		}
	}
	return true
}

// withinAny reports whether p lies wholly inside one of the saved ranges.
func withinAny(p netip.Prefix, ranges []netip.Prefix) bool {
	for _, r := range ranges {
		if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// IntervalPassed reports whether at least MinInterval has passed since the last
// search started, the gate a new search must pass.
func (s State) IntervalPassed(now time.Time) bool {
	return s.LastStart.IsZero() || !now.Before(s.LastStart.Add(MinInterval))
}

// Start decides how a search for the arriving job (ranges, ports, addrs) begins
// from the saved state (or the error Load returned for it). A missing file
// starts from the beginning with a new trial; a damaged file stays stopped
// until a person continues it; the same job goes on at its position without a
// new trial; a different job while the order that started it is still running
// is refused (one search per collector); a different job after that order was
// replaced or expired starts a new search, with a new trial, at the earliest a
// day after the last one started.
func Start(loaded State, loadErr error, ranges []netip.Prefix, ports []int, addrs []netip.Addr, now time.Time, orderID string) (State, error) {
	switch {
	case errors.Is(loadErr, ErrDamaged):
		return State{Stopped: true, StopReason: StopStateDamaged}, nil
	case errors.Is(loadErr, ErrMissing):
		return fresh(loaded, ranges, ports, addrs, now, orderID)
	}
	if loaded.Stopped {
		// The search stopped until a person continues it; it does not start
		// again by itself. A damaged file that was saved stays stopped the
		// same way.
		return loaded, nil
	}
	if loaded.Secret == [32]byte{} {
		// The previous search finished: a new search may start, at the
		// earliest a day after the last one, and it keeps the baselines and
		// endpoints the previous search found.
		if !loaded.IntervalPassed(now) {
			return State{}, ErrIntervalNotPassed
		}
		return fresh(loaded, ranges, ports, addrs, now, orderID)
	}
	if loaded.Continue(ranges, ports) {
		return loaded, nil
	}
	// A different job. Refuse only while the order that started this search is
	// still running; once that order has been replaced or expired, a new search
	// may start, at the earliest a day after the last one.
	if loaded.OrderID == orderID {
		return State{}, ErrSearchRunning
	}
	if !loaded.IntervalPassed(now) {
		return State{}, ErrIntervalNotPassed
	}
	return fresh(loaded, ranges, ports, addrs, now, orderID)
}

// fresh builds the state of a brand-new search: a new secret, the original set
// of addresses, the order's id and the start time. The baselines and endpoints
// of the previous search carry over into the next one.
func fresh(prev State, ranges []netip.Prefix, ports []int, addrs []netip.Addr, now time.Time, orderID string) (State, error) {
	secret, err := NewSecret()
	if err != nil {
		return State{}, err
	}
	return State{
		Ranges:    ranges,
		Ports:     ports,
		Addresses: addrs,
		Secret:    secret,
		LastStart: now,
		OrderID:   orderID,
		Baselines: prev.Baselines,
		Endpoints: prev.Endpoints,
		Finished:  prev.Finished,
	}, nil
}
