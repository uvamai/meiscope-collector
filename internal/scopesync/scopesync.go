// Package scopesync keeps an enrolled collector's set of scan scopes in step
// with the core: it fetches the signed scopes (GET /collector/v1/scopes),
// verifies each with the scope-signing keys pinned at enrolment, refuses a
// version lower than the last accepted for its id (scope.Tracker), keeps the
// last good set when a fetch fails, and drops the scopes the core no longer
// lists or that have expired.
//
// It decides which scopes may run; it never connects to a target.
package scopesync

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/retry"
	"github.com/uvamai/meiscope-collector/internal/scope"
)

// Refresh interval bounds (MEISCOPE_SCOPE_REFRESH).
const (
	DefaultRefresh = 5 * time.Minute
	MinRefresh     = time.Minute
	MaxRefresh     = time.Hour
)

// FailureBackoff is the wait after a failed fetch: it starts at 30 seconds,
// doubles, and never exceeds the refresh interval.
var FailureBackoff = retry.Policy{Base: 30 * time.Second}

// Fetcher returns the signed scopes the core lists, unverified.
type Fetcher func(ctx context.Context) ([]scope.Signed, error)

// KeyringFrom converts the pinned scope-signing keys of an identity into a
// keyring.
func KeyringFrom(keys []identity.ScopeSigningKey) (scope.Keyring, error) {
	m := map[string]ed25519.PublicKey{}
	for _, k := range keys {
		raw, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("scope-signing key %q: %w", k.KeyID, err)
		}
		m[k.KeyID] = raw
	}
	return scope.NewKeyring(m)
}

// Set is the current set of verified scopes.
type Set struct {
	// ErrorText is the text of an error in Status (default: its own). It is set
	// before the first use.
	ErrorText func(error) string

	fetch   Fetcher
	keys    func() (scope.Keyring, error)
	tracker *scope.Tracker
	clk     clock.Clock
	log     *slog.Logger

	mu        sync.Mutex
	held      map[string]entry // scope id -> last accepted version
	lastFetch time.Time        // last successful fetch
	lastTry   time.Time
	lastErr   error
	lastClass string // errorClass of lastErr
	refused   int    // entries refused by the last successful fetch
	// firstRefused is why the first entry of the last successful fetch was
	// refused; nil when none was.
	firstRefused error
	failures     int // consecutive failed fetches
	stopped      string
	dropped      bool // emptied by Drop and not fetched since
}

type entry struct {
	signed scope.Signed
	sc     *scope.Scope
}

// New returns an empty set. keys is called on every refresh, so keys
// renewed with the certificate take effect at once.
func New(fetch Fetcher, keys func() (scope.Keyring, error), tracker *scope.Tracker, clk clock.Clock, log *slog.Logger) *Set {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Set{fetch: fetch, keys: keys, tracker: tracker, clk: clk, log: log, held: map[string]entry{}}
}

// Refresh fetches the core's list once and replaces the set with the
// scopes that verify. When the fetch fails, the set is kept as it was (its
// expired scopes still drop out, see Signed) and the error is returned.
// A listed scope that fails verification, or whose version is lower than
// the last accepted for its id, is refused and logged; it does not stay in
// the set under its older version, because the core no longer lists that.
func (s *Set) Refresh(ctx context.Context) error {
	if s.Stopped() != "" {
		return fmt.Errorf("scope refresh stopped: %s", s.Stopped())
	}
	list, err := s.fetch(ctx)
	now := s.clk.Now()
	if err == nil {
		var ring scope.Keyring
		if ring, err = s.keys(); err == nil {
			s.replace(ctx, list, ring, now)
			return nil
		}
		err = fmt.Errorf("pinned scope-signing keys: %w", err)
	}
	s.mu.Lock()
	prevClass := s.lastClass
	s.lastTry, s.lastErr, s.lastClass = now, err, errorClass(err)
	s.failures++
	n := len(s.held)
	level := slog.LevelError
	if s.dropped {
		// The caller that dropped the set has said why; a fetch that keeps
		// failing the same way is not news, and no set is kept. A fetch that
		// fails otherwise than the one before (a network fault while the
		// core refuses the collector) is a warning, once per change.
		level = slog.LevelDebug
		if s.lastClass != prevClass {
			level = slog.LevelWarn
		}
	}
	s.mu.Unlock()
	if ctx.Err() == nil {
		s.log.Log(ctx, level, "scopes not fetched; keeping the last good set", "held", n, "error", err)
	}
	return err
}

// errorClass tells one kind of fetch failure from another: the text of the
// innermost wrapped error. The outer text can change on every attempt
// without the failure changing, e.g. with the local port of the connection. Two kinds need more than that text:
//   - a failed name lookup carries the local port of its own query as plain
//     text, so its class is the name and how the lookup failed;
//   - a connection to the proxy fails with the same innermost text as one to
//     the core. net/http marks it with the operation "proxyconnect".
func errorClass(err error) string {
	via := ""
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "proxyconnect" {
		via = "proxy: "
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		how := "failed"
		switch {
		case dns.IsNotFound:
			how = "not found"
		case dns.IsTimeout:
			how = "timed out"
		}
		return via + "lookup of " + dns.Name + " " + how
	}
	for {
		inner := errors.Unwrap(err)
		if inner == nil {
			return via + err.Error()
		}
		err = inner
	}
}

// maxRefusedLogs is how many refused scopes one refresh logs one by one.
const maxRefusedLogs = 20

func (s *Set) replace(ctx context.Context, list []scope.Signed, ring scope.Keyring, now time.Time) {
	next := map[string]entry{}
	refused := 0
	var first error
	for _, sg := range list {
		sc, err := scope.VerifyKeyring(sg, ring, now)
		if err == nil {
			if _, dup := next[sc.ID]; dup {
				err = fmt.Errorf("%w: scope %s is listed twice", scope.ErrInvalid, sc.ID)
			}
		}
		if err == nil {
			err = s.tracker.Accept(sc, sg.Payload)
		}
		if err != nil {
			if first == nil {
				first = err
			}
			if refused++; refused > maxRefusedLogs {
				continue
			}
			attrs := []any{"key_id", platform.Clip(sg.KeyID, 100), "error", err}
			if sc != nil {
				attrs = append(attrs, "scope", sc.ID, "version", sc.Version)
			}
			s.log.ErrorContext(ctx, "scope refused", attrs...)
			continue
		}
		next[sc.ID] = entry{signed: sg, sc: sc}
	}
	if refused > maxRefusedLogs {
		s.log.ErrorContext(ctx, "more scopes refused than are logged one by one", "refused", refused, "logged", maxRefusedLogs)
	}
	s.mu.Lock()
	prev := s.held
	s.held, s.lastFetch, s.lastTry, s.lastErr, s.lastClass, s.refused, s.failures, s.dropped = next, now, now, nil, "", refused, 0, false
	s.firstRefused = first
	s.mu.Unlock()
	for id, e := range next {
		if p, ok := prev[id]; !ok {
			s.log.InfoContext(ctx, "scope accepted", "scope", id, "version", e.sc.Version, "targets", len(e.sc.Targets), "not_after", e.sc.NotAfter)
		} else if p.sc.Version != e.sc.Version {
			s.log.InfoContext(ctx, "scope updated", "scope", id, "version", e.sc.Version, "previous", p.sc.Version, "targets", len(e.sc.Targets))
		}
	}
	for id := range prev {
		if _, ok := next[id]; !ok {
			s.log.InfoContext(ctx, "scope dropped: the core no longer lists a valid version of it", "scope", id)
		}
	}
}

// live returns the held entries valid at now, sorted by scope id.
func (s *Set) live(now time.Time) []entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped != "" {
		return nil
	}
	out := make([]entry, 0, len(s.held))
	for _, e := range s.held {
		if !now.Before(e.sc.NotBefore) && now.Before(e.sc.NotAfter) {
			out = append(out, e)
		}
	}
	slices.SortFunc(out, func(a, b entry) int { return cmp.Compare(a.sc.ID, b.sc.ID) })
	return out
}

// Signed returns the verified scopes, as the core signed them, that are
// valid now: what a schedule may run. It is empty once the set is stopped.
func (s *Set) Signed() []scope.Signed {
	live := s.live(s.clk.Now())
	out := make([]scope.Signed, len(live))
	for i, e := range live {
		out[i] = e.signed
	}
	return out
}

// Scopes returns the decoded scopes of Signed.
func (s *Set) Scopes() []*scope.Scope {
	live := s.live(s.clk.Now())
	out := make([]*scope.Scope, len(live))
	for i, e := range live {
		out[i] = e.sc
	}
	return out
}

// Stop empties the set for good and ends Run: nothing may run, for the
// reason given (for example an expired collector certificate).
func (s *Set) Stop(reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopped = reason
	s.held = map[string]entry{}
}

// Drop empties the set without stopping it: nothing may run until a later
// Refresh brings scopes back (the core refuses this collector for now).
// Until then a failed fetch is logged at debug level, not as an error.
func (s *Set) Drop(ctx context.Context, reason string) {
	s.mu.Lock()
	prev := s.held
	s.held, s.dropped = map[string]entry{}, true
	s.mu.Unlock()
	for id := range prev {
		s.log.InfoContext(ctx, "scope dropped: "+reason, "scope", id)
	}
}

// Stopped returns the reason the set was stopped, or "".
func (s *Set) Stopped() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopped
}

// FirstRefused is why the first refused entry of the last successful fetch
// was refused, or nil when the fetch refused none. The health report turns it
// into a fixed word; its text is never sent.
func (s *Set) FirstRefused() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.firstRefused
}

// Status is what the collector's status output shows of the set.
type Status struct {
	Count     int       `json:"count"`
	IDs       []string  `json:"ids"`
	LastFetch time.Time `json:"last_fetch,omitzero"`
	LastTry   time.Time `json:"last_attempt,omitzero"`
	LastError string    `json:"last_error,omitempty"`
	Refused   int       `json:"refused_in_last_fetch"`
	Stopped   string    `json:"stopped,omitempty"`
}

// Status reports the set.
func (s *Set) Status() Status {
	sc := s.Scopes()
	ids := make([]string, len(sc))
	for i, x := range sc {
		ids[i] = x.ID
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Status{
		Count: len(ids), IDs: ids, LastFetch: s.lastFetch, LastTry: s.lastTry,
		Refused: s.refused, Stopped: s.stopped,
	}
	switch {
	case s.lastErr == nil:
	case s.ErrorText != nil:
		st.LastError = s.ErrorText(s.lastErr)
	default:
		st.LastError = s.lastErr.Error()
	}
	return st
}

// Wait returns how long to wait before the next refresh: every after a
// good fetch, FailureBackoff (capped at every) after a failed one.
func (s *Set) Wait(every time.Duration) time.Duration {
	s.mu.Lock()
	f := s.failures
	s.mu.Unlock()
	if f == 0 {
		return every
	}
	p := FailureBackoff
	p.Max = every
	return p.Delay(f - 1)
}

// Run refreshes the set every interval until ctx ends or the set is
// stopped.
func (s *Set) Run(ctx context.Context, every time.Duration) {
	for s.Stopped() == "" {
		_ = s.Refresh(ctx) // logged by Refresh
		if s.clk.Sleep(ctx, s.Wait(every)) != nil {
			return
		}
	}
}
