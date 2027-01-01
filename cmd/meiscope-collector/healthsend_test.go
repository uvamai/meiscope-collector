package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/health"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/runner"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/scopesync"
	"github.com/uvamai/meiscope-collector/internal/search"
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// TestHealthSenderOffUntilContract: under contract 0.13.0 no report goes, and
// the unmeasured parts are never filled in.
func TestHealthSenderOffUntilContract(t *testing.T) {
	if healthSendReady {
		t.Fatal("the health sender is on, but the vendored contract still needs parts this collector does not measure")
	}
	r := health.Report{Version: "dev", Sender: health.Sender{State: senderOK}}
	before := r
	if err := notMeasured(&r); !errors.Is(err, errNotMeasured) {
		t.Fatalf("notMeasured: %v", err)
	}
	if !reflect.DeepEqual(r, before) {
		t.Fatalf("notMeasured wrote a value: %+v", r)
	}
}

// withUnmeasured fills the parts this collector does not measure with valid
// words, in the test only, so that health.Check judges the measured parts.
func withUnmeasured(r health.Report) health.Report {
	r.Buffer = health.Buffer{State: "ok"}
	r.Streams = []health.Stream{}
	return r
}

func TestHealthPartsFromRealStates(t *testing.T) {
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	fetched := now.Add(-time.Minute)
	for name, c := range map[string]struct {
		in         healthInput
		scans      string
		reason     string
		accepted   int
		lastTimes  bool
		sender     string
		blockedWhy string
	}{
		"running":          {in: healthInput{sender: senderOK, probing: "active", scopes: scopesync.Status{Count: 2, LastTry: fetched, LastFetch: fetched}, lastDone: fetched}, scans: "ok", accepted: 2, lastTimes: true, sender: senderOK},
		"no scope":         {in: healthInput{sender: senderModeUnknown, probing: "active"}, scans: "no_scope", sender: senderModeUnknown},
		"scope refused":    {in: healthInput{sender: senderOK, probing: "active", scopes: scopesync.Status{Refused: 1}, refusedErr: fmt.Errorf("x: %w", scope.ErrBadSignature)}, scans: "scope_refused", reason: "signature", sender: senderOK},
		"refused unknown":  {in: healthInput{sender: senderOK, probing: "active", scopes: scopesync.Status{Refused: 1}, refusedErr: errors.New("other")}, scans: "scope_refused", reason: "other", sender: senderOK},
		"paused":           {in: healthInput{sender: senderOK, probing: "paused", scopes: scopesync.Status{Count: 1}}, scans: "paused", accepted: 1, sender: senderOK},
		"blocked":          {in: healthInput{sender: senderBlocked, blockReason: "setting_missing", probing: "active", blocked: true, scopes: scopesync.Status{Count: 1}}, scans: "blocked", accepted: 1, sender: senderBlocked, blockedWhy: "setting_missing"},
		"stopped schedule": {in: healthInput{sender: senderOK, probing: "stopped", scopes: scopesync.Status{Count: 1}}, scans: "blocked", accepted: 1, sender: senderOK},
	} {
		c.in.now, c.in.version = now, "dev"
		r := healthParts(c.in, &healthSince{})
		switch {
		case r.Scans.State != c.scans || r.Scans.RefusedReason != c.reason || r.Scans.Accepted != c.accepted:
			t.Errorf("%s: scans %+v", name, r.Scans)
		case r.Sender.State != c.sender || r.Sender.BlockedReason != c.blockedWhy:
			t.Errorf("%s: sender %+v", name, r.Sender)
		case (r.Scans.LastAttempt != nil) != c.lastTimes || (r.Scans.LastSuccess != nil) != c.lastTimes || (r.Scans.LastFinished != nil) != c.lastTimes:
			t.Errorf("%s: a time that was never seen is sent, or a seen one is missing: %+v", name, r.Scans)
		case !r.SentAt.Equal(now) || !r.Sender.Since.Equal(now) || !r.Scans.Since.Equal(now):
			t.Errorf("%s: times %v %v %v", name, r.SentAt, r.Sender.Since, r.Scans.Since)
		case r.NotAllowed != nil:
			t.Errorf("%s: not_allowed is sent, but the runtime does not gather it", name)
		}
		if err := health.Check(withUnmeasured(r)); err != nil {
			t.Errorf("%s: the measured parts break the contract: %v", name, err)
		}
	}
}

// TestHealthSinceIsWhenTheWordChanged: since stays while the word stays and
// moves when it changes.
func TestHealthSinceIsWhenTheWordChanged(t *testing.T) {
	var h healthSince
	t1 := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	t2, t3 := t1.Add(5*time.Minute), t1.Add(10*time.Minute)
	h.note(senderOK, "ok", t1)
	if s, sc := h.note(senderOK, "ok", t2); !s.Equal(t1) || !sc.Equal(t1) {
		t.Fatalf("since moved without a change: %v %v", s, sc)
	}
	if s, sc := h.note(senderOK, "paused", t3); !s.Equal(t1) || !sc.Equal(t3) {
		t.Fatalf("since after a change: %v %v", s, sc)
	}
}

// TestSenderStateFromCoreAnswers: the sender word follows the core's answers
// and the collector's own mode.
func TestSenderStateFromCoreAnswers(t *testing.T) {
	var buf bytes.Buffer
	for name, c := range map[string]struct {
		hashed bool
		state  coreModeState
		want   string
	}{
		"no answer yet":          {false, coreModeNone, senderModeUnknown},
		"full":                   {false, coreModeFull, senderOK},
		"clear, core hashes":     {false, coreModeMetadataOnly, senderMetadataOnly},
		"hashed, core hashes":    {true, coreModeMetadataOnly, senderOK},
		"core names no mode":     {true, coreModeUnknown, senderModeUnknown},
		"server too old":         {false, coreModeServerTooOld, senderServerTooOld},
		"hashed, server too old": {true, coreModeServerTooOld, senderServerTooOld},
	} {
		p := privacy.Full()
		if c.hashed {
			p = hashingPolicy(t)
		}
		d := dmFor(p, &buf)
		noteState(d, c.state)
		if got := d.senderState(); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
	d := dmFor(hashingPolicy(t), &buf)
	noteState(d, coreModeFull)
	d.mu.Lock()
	d.hashesRefused = true
	d.mu.Unlock()
	if got := d.senderState(); got != senderHashesRefused {
		t.Errorf("hashes refused: %s", got)
	}
	d = dmFor(privacy.Full(), &buf)
	noteState(d, coreModeFull)
	d.mu.Lock()
	d.ended = true
	d.mu.Unlock()
	if got := d.senderState(); got != senderMetadataOnly {
		t.Errorf("clear collector stopped by a host_not_masked: %s", got)
	}
}

func TestHealthReasonWords(t *testing.T) {
	for err, want := range map[error]string{
		fmt.Errorf("a: %w", scope.ErrUnsigned):    "signature",
		fmt.Errorf("a: %w", scope.ErrUnknownKey):  "unknown_key",
		fmt.Errorf("a: %w", scope.ErrReplayed):    "version",
		fmt.Errorf("a: %w", scope.ErrExpired):     "validity",
		fmt.Errorf("a: %w", scope.ErrNotYetValid): "validity",
		scope.ErrInvalid:                          "other",
	} {
		if got := refusedReason(err); got != want {
			t.Errorf("refusedReason(%v) = %s, want %s", err, got, want)
		}
	}
	for err, want := range map[error]string{
		privacy.ErrNoPolicy:                      "setting_missing",
		fmt.Errorf("a: %w", errSetupNotFinished): "init_missing",
		fmt.Errorf("a: %w", privacy.ErrNoKey):    "key_missing",
		nil:                                      "other",
		privacy.ErrWeakKey:                       "other",
	} {
		if got := blockedReason(err); got != want {
			t.Errorf("blockedReason(%v) = %s, want %s", err, got, want)
		}
	}
}

// TestHealthReportFromRuntime: the report parts come from the runtime's own
// states: the scopes it holds, the schedule and a run that ended. No report
// is built while the contract needs unmeasured parts.
func TestHealthReportFromRuntime(t *testing.T) {
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	rt := f.runtime(t, platform.Config{})
	// The sender starts after the lock and the mode are in hand (run).
	in := rt.healthInput()
	if got := scansWord(in); got != "blocked" {
		t.Fatalf("without the lock of the state directory: scans %s", got)
	}
	l, enrolled, err := shareMode(context.Background(), rt.store.Dir(), statedir.LockWait)
	if err != nil || !enrolled {
		t.Fatalf("shareMode: %v (enrolled %v)", err, enrolled)
	}
	rt.mode = l
	t.Cleanup(func() { giveBack(l) })
	if !rt.loadMode(context.Background()) {
		t.Fatal("the mode could not be loaded")
	}
	done := make(chan struct{})
	rt.sched.runFn = func(context.Context, *scope.Scope, func(submit.Observation)) (runner.Report, error) {
		defer close(done)
		return runner.Report{}, nil
	}
	ctx := context.Background()
	in = rt.healthInput()
	if got := scansWord(in); got != "no_scope" || in.sender == senderBlocked || !in.lastDone.IsZero() {
		t.Fatalf("before any scope: scans %s, sender %s, last done %v", got, in.sender, in.lastDone)
	}
	f.core.SetScopes(corePayload(t, "scope-a", 1, clk.Now()))
	if err := rt.scopes.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	rt.sched.tick(ctx)
	<-done
	settle(t, rt.sched)
	in = rt.healthInput()
	if got := scansWord(in); got != "ok" || in.scopes.Count != 1 || in.lastDone.IsZero() || in.scopes.LastFetch.IsZero() {
		t.Fatalf("after a run: scans %s, %+v, last done %v", got, in.scopes, in.lastDone)
	}
	if in.searches != nil {
		t.Fatalf("searches without a search: %+v", in.searches)
	}
	if _, err := rt.healthReport(&healthSince{}); !errors.Is(err, errNotMeasured) {
		t.Fatalf("a report was built under the old contract: %v", err)
	}
}

// TestHealthSearchesFromTheKeptPosition: the searches part is the search the
// collector keeps, judged against the order it holds; one number per list
// when it hashes; nothing without a search.
func TestHealthSearchesFromTheKeptPosition(t *testing.T) {
	ss := newSearchSchedule(t, "", freshAnswer)
	const id = "0b6f3a52-1c2d-4e5f-8a9b-0c1d2e3f4a5b" // the core issues uuids
	sc := searchOrder(time.Now(), id, time.Minute)
	if got := ss.searchReports([]*scope.Scope{&sc}); got != nil {
		t.Fatalf("searches before any search: %+v", got)
	}
	ss.search.piece = func(_ context.Context, _ *search.Runner, st search.State, _ func(submit.Observation) error) (search.State, search.Report, error) {
		st.Step++
		return st, search.Report{Attempts: 1}, nil
	}
	ss.runSearch(context.Background(), &sc, time.Now())
	got := ss.searchReports([]*scope.Scope{&sc})
	if len(got) != 1 || got[0].ScopeID != id || got[0].Version != 1 || len(got[0].Counts.Planned) != 1 {
		t.Fatalf("searches %+v", got)
	}
	if err := health.CheckSearch(got[0]); err != nil {
		t.Fatalf("the search report breaks the contract: %v", err)
	}
	ss.search.hashed = func() bool { return true }
	if got := ss.searchReports([]*scope.Scope{&sc}); len(got) != 1 || got[0].State != "not_allowed" {
		t.Fatalf("a /30 search on a hashing collector: %+v", got)
	}
}
