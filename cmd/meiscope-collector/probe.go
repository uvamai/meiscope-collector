package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/runner"
	"github.com/uvamai/meiscope-collector/internal/scanstate"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/submit"
	"github.com/uvamai/meiscope-collector/pkg/probe"
)

// Probe settings (development enrolment path, beside the core's GET /scopes):
// MEISCOPE_SCOPE_FILE is a signed scope, or {"scopes":[...]} as the core
// serves them; MEISCOPE_SCOPE_KEYS is the pinned scope-signing keys, in the
// shape of the enrolment response ([{"key_id","public_key"}], base64 keys);
// MEISCOPE_SCOPE_STATE_FILE remembers accepted scope versions.
const (
	envScopeFile     = "MEISCOPE_SCOPE_FILE"
	envScopeKeys     = "MEISCOPE_SCOPE_KEYS"
	envScopeState    = "MEISCOPE_SCOPE_STATE_FILE"
	envInternalDeny  = "MEISCOPE_INTERNAL_DENY"
	envInternalAllow = "MEISCOPE_INTERNAL_ALLOW"
)

// scheduleTick is how often the schedule reloads the scope file and starts
// the runs that are due.
const scheduleTick = 5 * time.Second

// pinnedKey is one entry of MEISCOPE_SCOPE_KEYS.
type pinnedKey struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
}

func loadKeyring(path string) (scope.Keyring, error) {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", envScopeKeys, err)
	}
	var keys []pinnedKey
	if err := json.Unmarshal(b, &keys); err != nil {
		return nil, fmt.Errorf("%s: %w", envScopeKeys, err)
	}
	m := map[string]ed25519.PublicKey{}
	for _, k := range keys {
		raw, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("%s: key %q: %w", envScopeKeys, k.KeyID, err)
		}
		m[k.KeyID] = raw
	}
	ring, err := scope.NewKeyring(m)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", envScopeKeys, err)
	}
	return ring, nil
}

// readScopes reads a single signed scope or a {"scopes": [...]} list.
func readScopes(path string) ([]scope.Signed, error) {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", envScopeFile, err)
	}
	var list struct {
		Scopes []scope.Signed `json:"scopes"`
	}
	if err := json.Unmarshal(b, &list); err == nil && list.Scopes != nil {
		return list.Scopes, nil
	}
	var one scope.Signed
	if err := json.Unmarshal(b, &one); err != nil {
		return nil, fmt.Errorf("%s: %w", envScopeFile, err)
	}
	return []scope.Signed{one}, nil
}

// scopeSource returns the signed scopes a schedule may run: the scope file
// of a collector that is not enrolled, or the scopes an enrolled collector
// fetched from the core (scopesync.Set.Signed). Every scope is verified
// again here, against the pinned keys, before anything is planned.
type scopeSource func() ([]scope.Signed, error)

// scopeFileSource reads MEISCOPE_SCOPE_FILE on every tick.
func scopeFileSource(path string) scopeSource {
	return func() ([]scope.Signed, error) { return readScopes(path) }
}

// runFunc runs one scope: runner.Runner.Run, which holds every ScanPolicy
// guarantee (plan and deny list, rate per /24, one connection per
// target:port, windows, dry run, canary, pause). Tests replace it.
type runFunc func(ctx context.Context, sc *scope.Scope, emit func(submit.Observation)) (runner.Report, error)

// probeSchedule rescans every verified scope on its own interval. It runs
// only the scopes its source lists now: a scope that is no longer listed,
// has expired, or changed version has its run in progress cancelled at the
// next tick, and stopAll cancels everything at once. A run also ends by its
// own deadline: the scope's not_after, or the end of the collector's
// credential (deadline), whichever comes first.
//
// One scope runs at a time. The runner applies ScanPolicy (rate per /24,
// one connection per target:port) within a run; running scopes one after
// another keeps those limits true for the whole collector when two scopes
// cover the same targets or networks.
type probeSchedule struct {
	source   scopeSource
	keys     func() (scope.Keyring, error) // read on every tick: renewal may rotate them
	deadline func() time.Time              // zero: none beyond the scope's own
	tracker  *scope.Tracker
	run      *runner.Runner
	runFn    runFunc
	clk      clock.Clock
	log      *slog.Logger
	submit   func(context.Context, []submit.Observation) error
	// gate holds the local stop and the portal stop (pause.json); scanState,
	// when set (an enrolled collector), asks the core for the portal stop.
	gate      *scanstate.Gate
	scanState scanStateFunc
	// scanStateFailing is set while the core gives no scan state.
	scanStateFailing atomic.Bool
	// search is the range search's state between pieces (under mu).
	search searchState

	mu       sync.Mutex
	next     map[string]time.Time // scope ID -> next run
	running  map[string]scopeRun
	stopped  bool
	lastTick time.Time
	// lastDone is when a scope run last ended without an error (the health
	// report's scans.last_finished); zero before the first.
	lastDone time.Time
	live     int
	wg       sync.WaitGroup
}

// scopeRun is a scope run in progress.
type scopeRun struct {
	version int64
	cancel  context.CancelFunc
}

// tick verifies the listed scopes, cancels runs whose scope is gone or
// changed, and starts every run that is due. A scope that fails
// verification is never run; the others still are.
func (s *probeSchedule) tick(ctx context.Context) {
	now := s.clk.Now()
	live := map[string]*scope.Scope{}
	// Fail closed: without a readable source or keys nothing is live, so
	// every run in progress is cancelled.
	signed, err := s.source()
	if err != nil {
		s.log.ErrorContext(ctx, "scopes not loaded; no scope runs", "error", err)
		s.prune(ctx, live, now)
		return
	}
	ring, err := s.keys()
	if err != nil {
		s.log.ErrorContext(ctx, "scope-signing keys not loaded; no scope runs", "error", err)
		s.prune(ctx, live, now)
		return
	}
	if d := s.credentialEnd(); !d.IsZero() && !now.Before(d) {
		signed = nil // the collector's credential has ended: nothing may run
	}
	for _, sg := range signed {
		sc, err := scope.VerifyKeyring(sg, ring, now)
		if err == nil {
			err = s.tracker.Accept(sc, sg.Payload)
		}
		if err != nil {
			s.log.ErrorContext(ctx, "scope refused", "key_id", sg.KeyID, "error", err)
			continue
		}
		live[sc.ID] = sc
	}
	s.prune(ctx, live, now)
	runnable := make([]*scope.Scope, 0, len(live))
	for _, sc := range live {
		runnable = append(runnable, sc)
	}
	for _, sc := range s.pickSearches(ctx, runnable) {
		if s.run.Paused() {
			break
		}
		runCtx, ok := s.start(ctx, sc, now)
		if !ok {
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.done(sc.ID, sc.Version)
			if sc.Search != nil {
				s.runSearch(runCtx, sc, now)
				return
			}
			s.runScope(runCtx, sc, now)
		}()
	}
}

// prune cancels the runs of scopes that are not live any more, or whose
// version changed, and forgets their schedule.
func (s *probeSchedule) prune(ctx context.Context, live map[string]*scope.Scope, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastTick, s.live = now, len(live)
	for id, r := range s.running {
		sc, ok := live[id]
		switch {
		case !ok:
			s.log.InfoContext(ctx, "scope run cancelled: the scope is no longer valid or listed", "scope", id)
			r.cancel()
		case sc.Version != r.version:
			s.log.InfoContext(ctx, "scope run cancelled: a new version replaces it", "scope", id, "version", sc.Version)
			r.cancel()
			delete(s.next, id) // plan the new version at once
		}
	}
	for id := range s.next {
		if _, ok := live[id]; !ok {
			delete(s.next, id)
		}
	}
}

func (s *probeSchedule) credentialEnd() time.Time {
	if s.deadline == nil {
		return time.Time{}
	}
	return s.deadline()
}

// start marks a run of sc as running when it is due, the schedule is not
// stopped and no other scope is running; the returned context is
// cancelled by prune or stopAll, and ends by itself at the scope's
// not_after or the end of the collector's credential.
func (s *probeSchedule) start(ctx context.Context, sc *scope.Scope, now time.Time) (context.Context, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped || len(s.running) > 0 || now.Before(s.next[sc.ID]) {
		return nil, false
	}
	end := sc.NotAfter
	if d := s.credentialEnd(); !d.IsZero() && d.Before(end) {
		end = d
	}
	left := end.Sub(now)
	if left <= 0 {
		return nil, false
	}
	// A timeout from the schedule's clock: on the system clock it is the
	// same instant as end; the next tick's prune also checks validity.
	runCtx, cancel := context.WithTimeout(ctx, left)
	s.running[sc.ID] = scopeRun{version: sc.Version, cancel: cancel}
	return runCtx, true
}

func (s *probeSchedule) done(id string, version int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.running[id]; ok && r.version == version {
		r.cancel()
		delete(s.running, id)
	}
}

// stopAll cancels every run in progress and starts no new one, for good
// (an enrolled collector whose certificate expired).
func (s *probeSchedule) stopAll(reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.stopped {
		s.log.Warn("probing stopped", "reason", reason)
	}
	s.stopped = true
	for _, r := range s.running {
		r.cancel()
	}
	clear(s.next)
}

func (s *probeSchedule) isStopped() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopped
}

// scheduleStatus is what GET /status shows of the schedule.
type scheduleStatus struct {
	State    string    `json:"state"` // active, paused or stopped; refused is set by an enrolled run
	Scopes   int       `json:"scopes"`
	Running  int       `json:"running"`
	LastTick time.Time `json:"last_tick,omitzero"`
}

func (s *probeSchedule) status() scheduleStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := scheduleStatus{State: "active", Scopes: s.live, Running: len(s.running), LastTick: s.lastTick}
	switch {
	case s.stopped:
		st.State = "stopped"
	case s.run.Paused():
		st.State = "paused"
	}
	return st
}

func (s *probeSchedule) runScope(ctx context.Context, sc *scope.Scope, started time.Time) {
	var obs []submit.Observation
	rep, err := s.runFn(ctx, sc, func(o submit.Observation) { obs = append(obs, o) })
	s.mu.Lock()
	switch {
	case errors.Is(err, runner.ErrPaused):
		delete(s.next, sc.ID) // run again as soon as the runner resumes
	case ctx.Err() != nil:
		// Cancelled by prune or stopAll: prune has already decided when the
		// scope may run again.
	default:
		s.next[sc.ID] = started.Add(time.Duration(sc.RescanIntervalSeconds) * time.Second)
		if err == nil {
			s.lastDone = s.clk.Now()
		}
	}
	s.mu.Unlock()
	s.log.InfoContext(ctx, "scope run finished", "scope", sc.ID, "version", sc.Version,
		"planned", rep.Planned, "denied", rep.Denied, "attempts", rep.Attempts, "not_run", rep.NotRun,
		"outcomes", rep.Outcomes, "dry_run", rep.DryRun, "error", err)
	if len(obs) > 0 {
		if s.isStopped() {
			s.log.WarnContext(ctx, "observations not submitted: probing is stopped", "scope", sc.ID, "count", len(obs))
			return
		}
		// What a cancelled run already saw is still sent.
		subCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		if serr := s.submit(subCtx, obs); serr != nil {
			s.log.ErrorContext(ctx, "observations not submitted", "scope", sc.ID, "count", len(obs), "error", serr)
		}
	}
}

// loop ticks until ctx ends, then waits for the runs in progress.
func (s *probeSchedule) loop(ctx context.Context) {
	defer s.wg.Wait()
	if s.scanState != nil {
		s.wg.Go(func() { s.scanStateLoop(ctx) })
	}
	t := time.NewTicker(scheduleTick)
	defer t.Stop()
	for {
		s.tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// controlHandler adds POST /pause and POST /resume to the local health
// listener (127.0.0.1 by default). Pause cancels open probe connections at
// once and refuses new ones until resume. Both accept only loopback,
// same-origin requests (requireLocal), whatever address the listener binds:
// in a container, run them inside the container's network namespace.
func controlHandler(health http.Handler, g *scanstate.Gate, r *runner.Runner, log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", health)
	mux.HandleFunc("POST /pause", requireLocal(pauseHandler(g, r, log)))
	mux.HandleFunc("POST /resume", requireLocal(resumeHandler(g, log)))
	return mux
}

// newProbeSchedule builds the schedule from the environment, or returns nil
// when MEISCOPE_SCOPE_FILE is unset (the collector then only serves health).
func newProbeSchedule(getenv func(string) string, mode modeSource, sub *submit.Client, stdout io.Writer, log *slog.Logger) (*probeSchedule, error) {
	path := getenv(envScopeFile)
	if path == "" {
		return nil, nil //nolint:nilnil // no scope configured: nothing to schedule
	}
	keys := getenv(envScopeKeys)
	if keys == "" {
		return nil, fmt.Errorf("%s is set but %s is not: scopes are verified against pinned keys", envScopeFile, envScopeKeys)
	}
	ring, err := loadKeyring(keys)
	if err != nil {
		return nil, err
	}
	tr, err := scope.LoadTracker(getenv(envScopeState))
	if err != nil {
		return nil, err
	}
	if getenv(envScopeState) == "" {
		log.Warn(envScopeState + " is not set: accepted scope versions are not kept across restarts")
	}
	deny, err := loadInternalDeny(getenv)
	if err != nil {
		return nil, err
	}
	allow, allowErr := loadInternalAllow(getenv)
	var allowUnreadable bool
	switch {
	case allowErr != nil:
		// An unreadable allow line does not stop the schedule: it only means no
		// private address is scanned, exactly as with no line, and public
		// targets still run. The log names the setting and the bad entry.
		log.Error(allowUnreadableMessage, "error", allowErr)
		allow = nil
		allowUnreadable = true
	case allow == nil:
		log.Warn(allowMissingMessage)
	}
	s := newSchedule(scopeFileSource(path), func() (scope.Keyring, error) { return ring, nil }, tr, log, deny, allow, allowUnreadable)
	// Read once, here at the start, from the settings: a bad entry starts no
	// search piece and is logged at each one.
	own, ownErr := ownAddresses(getenv)
	s.search.ownAddrs = func() ([]netip.Addr, error) { return own, ownErr }
	if d := strings.TrimSpace(getenv(envStateDir)); d != "" {
		s.keepStops(d) // a stop survives a restart
	} else {
		log.Warn(envStateDir + " is not set: a stop set with POST /pause ends at a restart")
	}
	if sub != nil {
		s.submit = submitTo(mode, sub, log)
	} else {
		log.Warn("MEISCOPE_CORE_URL is not set: observations are written to standard output, not submitted")
		var mu sync.Mutex
		s.submit = func(ctx context.Context, obs []submit.Observation) error {
			mu.Lock()
			defer mu.Unlock()
			return writeDryRun(ctx, stdout, mode, obs, "", log)
		}
	}
	return s, nil
}

// loadInternalDeny reads MEISCOPE_INTERNAL_DENY: addresses and CIDR blocks
// the customer lists on the collector, never scanned whatever a scope says.
// An unreadable line is an error: the collector then refuses to scan at all
// rather than silently drop an exclusion.
func loadInternalDeny(getenv func(string) string) (*probe.Deny, error) {
	d, err := probe.ParseDeny(getenv(envInternalDeny))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", envInternalDeny, err)
	}
	return d, nil
}

// loadInternalAllow reads MEISCOPE_INTERNAL_ALLOW: the private addresses and
// blocks the collector may scan. An unreadable line is an error the caller
// decides how to handle: it only means no private address is scanned, so the
// service keeps running, unlike an unreadable deny line.
func loadInternalAllow(getenv func(string) string) (*probe.InternalAllow, error) {
	a, err := probe.ParseInternalAllow(getenv(envInternalAllow))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", envInternalAllow, err)
	}
	return a, nil
}

// newSchedule is a schedule over source with the default runner.
func newSchedule(source scopeSource, keys func() (scope.Keyring, error), tr *scope.Tracker, log *slog.Logger, deny *probe.Deny, allow *probe.InternalAllow, allowUnreadable bool) *probeSchedule {
	r := runner.New(runner.Options{Logger: log, Deny: deny, InternalAllow: allow, InternalAllowUnreadable: allowUnreadable})
	return &probeSchedule{
		source: source, keys: keys, tracker: tr, clk: clock.System{}, log: log,
		run: r, runFn: r.Run, gate: openGate("", r, clock.System{}, log),
		next: map[string]time.Time{}, running: map[string]scopeRun{},
	}
}

// keepStops makes the schedule keep its stops in pause.json in dir, read now,
// before the first connection.
func (s *probeSchedule) keepStops(dir string) {
	s.gate = openGate(dir, s.run, s.clk, s.log)
}

// submitTo sends observations with sub, in the form of the mode, and logs the
// core's answer. Records the core refused wrongly are offered again.
func submitTo(mode submitMode, sub *submit.Client, log *slog.Logger) func(context.Context, []submit.Observation) error {
	return func(ctx context.Context, obs []submit.Observation) error {
		obs, lost, err := mode.apply(ctx, obs, log)
		if err != nil {
			return err
		}
		lost() // a run is not repeated for them
		obs = append(mode.held(), obs...)
		res, err := sub.Submit(ctx, obs)
		if err == nil {
			mode.noteResult(obs, res)
			log.InfoContext(ctx, "observations submitted", "accepted", res.Accepted, "duplicates", res.Duplicates, "rejected", len(res.Rejected))
		}
		return err
	}
}
