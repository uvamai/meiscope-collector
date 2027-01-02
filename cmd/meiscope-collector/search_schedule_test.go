package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/runner"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/search"
	"github.com/uvamai/meiscope-collector/internal/submit"
	"github.com/uvamai/meiscope-collector/pkg/probe"
)

// searchOrders signs a search order on 10.20.0.0/30 port 443 and a normal
// order, and returns a source with both and the keyring.
func searchOrders(t *testing.T, extra ...scope.Scope) (scopeSource, func() (scope.Keyring, error)) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := scope.NewKeyring(map[string]ed25519.PublicKey{"k1": pub})
	if err != nil {
		t.Fatal(err)
	}
	sign := func(v any) scope.Signed {
		payload, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return scope.Signed{Payload: payload, Signature: ed25519.Sign(priv, payload), KeyID: "k1"}
	}
	now := time.Now()
	normal := scope.Scope{
		ID: "normal", TenantID: "tenant", Version: 1,
		Targets:       []scope.Target{{Host: "www.example.test", Port: 443}},
		Policy:        scope.ScanPolicy{RatePer24: 1, Burst: 1},
		Authorisation: scope.Authorisation{By: "owner@example.test", At: now.Add(-time.Hour), Document: "TEST-1"},
		NotBefore:     now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
	}
	signed := []scope.Signed{sign(searchOrder(now, "search", time.Minute)), sign(normal)}
	for _, e := range extra {
		signed = append(signed, sign(e))
	}
	return func() ([]scope.Signed, error) { return signed, nil },
		func() (scope.Keyring, error) { return ring, nil }
}

func searchOrder(now time.Time, id string, age time.Duration) scope.Scope {
	return scope.Scope{
		ID: id, TenantID: "tenant", Version: 1,
		Search:                &scope.Search{Ranges: []string{"10.20.0.0/30"}, Ports: []int{443}, MaxPerSecond: 10},
		RescanIntervalSeconds: scope.MinSearchInterval,
		Policy:                scope.ScanPolicy{RatePer24: 1, Burst: 1, ConnectTimeoutSeconds: 1},
		Authorisation:         scope.Authorisation{By: "owner@example.test", At: now.Add(-time.Hour), Document: "TEST-1"},
		NotBefore:             now.Add(-age), NotAfter: now.Add(time.Hour),
	}
}

// searchSchedule is an enrolled-like schedule: stops and the search position
// kept in dir, the given deny line and the internal allow list 10.0.0.0/8, the
// normal order's run recorded, and the core's scan state from answer.
type searchSched struct {
	*probeSchedule
	mu        sync.Mutex
	ran       []string
	submitted []submit.Observation
	asked     atomic.Int64
}

func newSearchSchedule(t *testing.T, deny string, answer func() (submit.ScanState, error), extra ...scope.Scope) *searchSched {
	t.Helper()
	var d *probe.Deny
	if deny != "" {
		var err error
		if d, err = probe.ParseDeny(deny); err != nil {
			t.Fatal(err)
		}
	}
	allow, err := probe.ParseInternalAllow("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	tr, err := scope.LoadTracker("")
	if err != nil {
		t.Fatal(err)
	}
	src, keys := searchOrders(t, extra...)
	ss := &searchSched{}
	dir := t.TempDir()
	ss.probeSchedule = newSchedule(src, keys, tr, quietLog(), d, allow, false)
	ss.keepStops(dir)
	ss.keepSearch(dir, true)
	ss.search.hashed = func() bool { return false } // the test orders are /30s
	ss.scanState = func(context.Context, uint64, uint64) (submit.ScanState, error) {
		ss.asked.Add(1)
		return answer()
	}
	ss.runFn = func(_ context.Context, sc *scope.Scope, _ func(submit.Observation)) (runner.Report, error) {
		ss.mu.Lock()
		ss.ran = append(ss.ran, sc.ID)
		ss.mu.Unlock()
		return runner.Report{}, nil
	}
	ss.submit = func(_ context.Context, obs []submit.Observation) error {
		ss.mu.Lock()
		ss.submitted = append(ss.submitted, obs...)
		ss.mu.Unlock()
		return nil
	}
	return ss
}

func (ss *searchSched) runOnce(t *testing.T) {
	t.Helper()
	ss.tick(context.Background())
	ss.wg.Wait()
	ss.tick(context.Background()) // the normal order and the search run one at a time
	ss.wg.Wait()
}

func freshAnswer() (submit.ScanState, error) { return submit.ScanState{Number: 1}, nil }

// TestSearchOrderBesideNormalOrderThroughSchedule: a collector that is not
// enrolled (no state directory, no scan state) does not run a search order;
// the normal order beside it still runs.
func TestSearchOrderBesideNormalOrderThroughSchedule(t *testing.T) {
	tr, err := scope.LoadTracker("")
	if err != nil {
		t.Fatal(err)
	}
	src, keys := searchOrders(t)
	var ran []string
	s := newSchedule(src, keys, tr, quietLog(), nil, nil, false)
	s.runFn = func(_ context.Context, sc *scope.Scope, _ func(submit.Observation)) (runner.Report, error) {
		ran = append(ran, sc.ID)
		return runner.Report{}, nil
	}
	s.submit = func(context.Context, []submit.Observation) error { return nil }
	for range 2 {
		s.tick(context.Background())
		s.wg.Wait()
	}
	if len(ran) != 1 || ran[0] != "normal" {
		t.Fatalf("schedule ran %v, want only the normal order", ran)
	}
	if s.search.lastAt != (time.Time{}) {
		t.Fatal("a search piece ran without a scan state")
	}
}

// TestSearchNeedsFreshScanState (S7): against today's core (503 not_in_use),
// or with no answer at all, no search piece starts, nothing is written and the
// normal order still runs.
func TestSearchNeedsFreshScanState(t *testing.T) {
	for name, answer := range map[string]func() (submit.ScanState, error){
		"503": func() (submit.ScanState, error) {
			return submit.ScanState{}, &submit.PermanentError{Status: http.StatusServiceUnavailable}
		},
		"no answer": func() (submit.ScanState, error) { return submit.ScanState{}, errors.New("no connection") },
		"bad answer": func() (submit.ScanState, error) {
			return submit.ScanState{}, submit.ErrScanStateInvalid
		},
		"paused": func() (submit.ScanState, error) { return submit.ScanState{Paused: true, Number: 1}, nil },
	} {
		t.Run(name, func(t *testing.T) {
			ss := newSearchSchedule(t, "", answer)
			ss.runOnce(t)
			if ss.asked.Load() == 0 {
				t.Fatal("the search did not ask for the scan state")
			}
			if !ss.search.lastAt.IsZero() {
				t.Fatalf("a search piece ran: %+v", ss.search.last)
			}
			if _, err := os.Stat(ss.search.path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("search position written without a fresh answer: %v", err)
			}
			if name != "paused" && (len(ss.ran) != 1 || ss.ran[0] != "normal") {
				t.Fatalf("normal order: ran %v", ss.ran)
			}
		})
	}
}

// TestScheduledSearchUsesCollectorDeny (M5): the schedule's search uses the
// collector's own deny list: every place of a denied range is refused and
// nothing is sent. The control run without the deny line refuses nothing.
func TestScheduledSearchUsesCollectorDeny(t *testing.T) {
	ss := newSearchSchedule(t, "10.20.0.0/24", freshAnswer)
	ss.runOnce(t)
	if ss.search.lastAt.IsZero() {
		t.Fatal("the search piece did not run with a fresh answer")
	}
	rep := ss.search.last
	if rep.Refused == 0 || rep.Attempts != 0 || len(ss.submitted) != 0 {
		t.Fatalf("denied range: refused %d, attempts %d, submitted %d; want refusals only", rep.Refused, rep.Attempts, len(ss.submitted))
	}
	if _, err := os.Stat(ss.search.path); err != nil {
		t.Fatalf("search position not saved: %v", err)
	}

	ctl := newSearchSchedule(t, "", freshAnswer)
	ctl.runOnce(t)
	if ctl.search.last.Refused != 0 || ctl.search.lastAt.IsZero() {
		t.Fatalf("control: refused %d, ran %v; want 0 refusals", ctl.search.last.Refused, !ctl.search.lastAt.IsZero())
	}
}

// TestOneSearchPerCollector: of two search orders only one runs: the earliest
// not_before (contract two_searches); the other is never started.
func TestOneSearchPerCollector(t *testing.T) {
	older := searchOrder(time.Now(), "search-older", time.Hour)
	ss := newSearchSchedule(t, "10.20.0.0/24", freshAnswer, older)
	ss.runOnce(t)
	if ss.search.order != "search-older" {
		t.Fatalf("search running %q, want search-older", ss.search.order)
	}
	for _, id := range ss.ran {
		if id == "search" {
			t.Fatal("the second search ran")
		}
	}
	if _, ok := ss.next["search"]; ok {
		t.Fatal("the second search order was scheduled")
	}
	if !filepath.IsAbs(ss.search.path) {
		t.Fatal("position path not absolute")
	}
}

// TestSearchResultsKeptWhenSubmitFails (S6): results the core did not take are
// kept and offered again, unchanged, and no new contact is made while they
// wait; the position is saved, so the contacted places are not contacted
// again. Only after the core takes them does the next piece run.
func TestSearchResultsKeptWhenSubmitFails(t *testing.T) {
	ss := newSearchSchedule(t, "", freshAnswer)
	sent := []submit.Observation{
		{Method: submit.MethodProbe, Outcome: submit.OutcomeCertSeen, Origin: submit.OriginSearch, ObservedAt: time.Unix(1, 0).UTC()},
		{Method: submit.MethodProbe, Outcome: submit.OutcomeCertSeen, Origin: submit.OriginSearch, ObservedAt: time.Unix(2, 0).UTC()},
	}
	var pieces atomic.Int64
	ss.search.piece = func(_ context.Context, _ *search.Runner, st search.State, emit func(submit.Observation) error) (search.State, search.Report, error) {
		if pieces.Add(1) == 1 {
			for _, o := range sent {
				if err := emit(o); err != nil {
					return st, search.Report{}, err
				}
			}
		}
		st.Step++
		return st, search.Report{Attempts: 1}, nil
	}
	fail := true
	var delivered [][]submit.Observation
	var piecesAtDelivery []int64
	ss.submit = func(_ context.Context, obs []submit.Observation) error {
		if fail {
			return errors.New("core unreachable")
		}
		delivered = append(delivered, slices.Clone(obs))
		piecesAtDelivery = append(piecesAtDelivery, pieces.Load())
		return nil
	}
	sc := searchOrder(time.Now(), "search", time.Minute)
	ctx := context.Background()

	ss.runSearch(ctx, &sc, time.Now()) // contacts, the send fails
	if pieces.Load() != 1 || len(ss.search.pending) != 2 {
		t.Fatalf("after a failed send: %d pieces, %d pending; want 1 and 2", pieces.Load(), len(ss.search.pending))
	}
	saved, err := search.Load(ss.search.path)
	if err != nil || saved.Step == 0 {
		t.Fatalf("position not moved past the contacted places: step %d, %v", saved.Step, err)
	}
	ss.runSearch(ctx, &sc, time.Now()) // the core is still away
	if pieces.Load() != 1 {
		t.Fatalf("a new piece ran while results waited: %d pieces", pieces.Load())
	}
	fail = false
	ss.runSearch(ctx, &sc, time.Now())
	if len(delivered) == 0 || !reflect.DeepEqual(delivered[0], sent) || piecesAtDelivery[0] != 1 {
		t.Fatalf("delivered %v at piece %v; want the same 2 results before any new piece", delivered, piecesAtDelivery)
	}
	if len(ss.search.pending) != 0 {
		t.Fatalf("%d results still pending after the core took them", len(ss.search.pending))
	}
}

// TestNarrowedOrderSkipsExcluded: a search that started under v1 of an
// order goes on under v2, which denies one address. The runner of the v2 piece
// may not contact that address; every other place stays contactable.
func TestNarrowedOrderSkipsExcluded(t *testing.T) {
	ss := newSearchSchedule(t, "", freshAnswer)
	denied := netip.MustParseAddr("10.20.0.1")
	var contactable map[netip.Addr]bool
	ss.search.piece = func(_ context.Context, r *search.Runner, st search.State, _ func(submit.Observation) error) (search.State, search.Report, error) {
		contactable = map[netip.Addr]bool{}
		for _, a := range st.Addresses {
			contactable[a] = r.Contactable(a, 443)
		}
		return st, search.Report{}, nil
	}
	ctx := context.Background()
	v1 := searchOrder(time.Now(), "search", time.Minute)
	ss.runSearch(ctx, &v1, time.Now())
	if !contactable[denied] || len(contactable) != 4 {
		t.Fatalf("v1: contactable %v, want all 4 addresses", contactable)
	}
	v2 := v1
	v2.Version = 2
	v2.Policy.Deny = []string{"10.20.0.1"}
	ss.runSearch(ctx, &v2, time.Now())
	if contactable[denied] {
		t.Fatalf("v2: the address v2 denies is still contactable: %v", contactable)
	}
	for a, ok := range contactable {
		if a != denied && !ok {
			t.Fatalf("v2: %v not contactable, want only %v taken out", a, denied)
		}
	}
}

// TestSearchNeverContactsOwnAddress: an address of the collector itself
// inside the order is taken out of the search; an unreadable
// MEISCOPE_OWN_ADDRESSES starts no piece.
func TestSearchNeverContactsOwnAddress(t *testing.T) {
	ss := newSearchSchedule(t, "", freshAnswer)
	mine := netip.MustParseAddr("10.20.0.2")
	ss.search.ownAddrs = func() ([]netip.Addr, error) {
		return ownAddresses(func(k string) string {
			if k == envOwnAddresses {
				return " 10.20.0.2 "
			}
			return ""
		})
	}
	var contactable map[netip.Addr]bool
	pieces := 0
	ss.search.piece = func(_ context.Context, r *search.Runner, st search.State, _ func(submit.Observation) error) (search.State, search.Report, error) {
		pieces++
		contactable = map[netip.Addr]bool{}
		for _, a := range st.Addresses {
			contactable[a] = r.Contactable(a, 443)
		}
		return st, search.Report{}, nil
	}
	ctx := context.Background()
	o := searchOrder(time.Now(), "search", time.Minute)
	ss.runSearch(ctx, &o, time.Now())
	if len(contactable) != 4 || contactable[mine] {
		t.Fatalf("contactable %v: the collector's own address %v must be taken out", contactable, mine)
	}
	for a, ok := range contactable {
		if a != mine && !ok {
			t.Fatalf("%v not contactable, want only %v taken out", a, mine)
		}
	}
	ss.search.ownAddrs = func() ([]netip.Addr, error) {
		return ownAddresses(func(k string) string {
			if k == envOwnAddresses {
				return "10.20.0.2,not-an-address"
			}
			return ""
		})
	}
	ss.runSearch(ctx, &o, time.Now())
	if pieces != 1 {
		t.Fatalf("%d pieces ran; an unreadable %s must start none", pieces, envOwnAddresses)
	}
}

// TestSearchSeedsHealthCheckFromFoundEndpoints: the first piece has no
// endpoints, so no health candidates; the endpoints it found are saved and
// seed the health check of the next piece.
func TestSearchSeedsHealthCheckFromFoundEndpoints(t *testing.T) {
	ss := newSearchSchedule(t, "", freshAnswer)
	var seen []int
	found := []search.Endpoint{
		{Addr: netip.MustParseAddr("10.20.0.1"), Port: 443},
		{Addr: netip.MustParseAddr("10.20.0.3"), Port: 443},
	}
	ss.search.piece = func(_ context.Context, r *search.Runner, st search.State, _ func(submit.Observation) error) (search.State, search.Report, error) {
		seen = append(seen, r.HealthCandidates())
		if len(st.Endpoints) == 0 {
			st.Endpoints = found
		}
		return st, search.Report{}, nil
	}
	ctx := context.Background()
	o := searchOrder(time.Now(), "search", time.Minute)
	ss.runSearch(ctx, &o, time.Now())
	ss.runSearch(ctx, &o, time.Now())
	if len(seen) != 2 || seen[0] != 0 || seen[1] != len(found) {
		t.Fatalf("health candidates per piece %v, want [0 %d]", seen, len(found))
	}
}

// TestSharedStateDirRunsNoSearch: a state directory other users could change
// holds no search position, so no search runs.
func TestSharedStateDirRunsNoSearch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the access list is set by the installer on Windows")
	}
	ss := newSearchSchedule(t, "", freshAnswer)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o770); err != nil { //nolint:gosec // G302: the test needs a group-writable directory, the state the collector must refuse
		t.Fatal(err)
	}
	ss.search.path = ""
	ss.keepSearch(dir, true)
	if ss.search.path != "" {
		t.Fatalf("search position kept in a group-writable directory: %s", ss.search.path)
	}
	ss.keepStops(dir)
	if ss.gate.DirRefused() == nil || !ss.gate.Paused() {
		t.Fatal("the stop was kept in a group-writable directory")
	}
}

// TestFinishedSearchIsKeptWithItsOrder: the piece that ends a search keeps
// its report in the saved position, with the order's id and version, the
// collector's deny line and its own address counted as denied, so the next
// search still reports it.
func TestFinishedSearchIsKeptWithItsOrder(t *testing.T) {
	ss := newSearchSchedule(t, "10.20.0.3", freshAnswer)
	ss.search.ownAddrs = func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("10.20.0.2")}, nil }
	ss.search.piece = func(_ context.Context, _ *search.Runner, st search.State, _ func(submit.Observation) error) (search.State, search.Report, error) {
		st.Totals = &search.Totals{
			Tried: []int{2}, Certificates: []int{2}, TLSWithoutCertificate: []int{0}, OpenWithoutTLS: []int{0},
			Refused: []int{0}, NoAnswer: []int{0}, OwnErrors: []int{0}, AddressesAnswered: []int{2}, KnownSilent: []int{0},
			FirstContact: st.LastStart, Ended: st.LastStart.Add(time.Minute),
		}
		st.Secret = [32]byte{} // the search ended
		return st, search.Report{}, nil
	}
	o := searchOrder(time.Now(), "search", time.Minute)
	o.Version = 7
	ss.runSearch(context.Background(), &o, time.Now())
	st, err := search.Load(ss.search.path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Finished == nil {
		t.Fatal("the finished search was not kept")
	}
	r := st.Finished.Report
	if r.ScopeID != "search" || r.Version != 7 || r.State != "finished" ||
		!slices.Equal(r.Counts.Planned, []int{2}) || !slices.Equal(r.Counts.AddressesDenied, []int{2}) {
		t.Fatalf("kept report = %+v", r)
	}
}

// TestSearchSwitchOffRunsNoSearch: with MEISCOPE_NETWORK_SEARCH not true the
// search order is held and not scheduled; the normal order beside it still
// runs.
func TestSearchSwitchOffRunsNoSearch(t *testing.T) {
	ss := newSearchSchedule(t, "10.20.0.0/24", freshAnswer)
	ss.search.path, ss.search.off = "", false
	ss.keepSearch(t.TempDir(), false)
	ss.runOnce(t)
	if !ss.search.off || ss.search.path != "" {
		t.Fatalf("switch off, search state %+v", ss.search)
	}
	if _, ok := ss.next["search"]; ok {
		t.Fatal("the search order was scheduled with the switch off")
	}
	if ss.search.lastAt != (time.Time{}) || slices.Contains(ss.ran, "search") {
		t.Fatal("a search piece ran with the switch off")
	}
	if !slices.Contains(ss.ran, "normal") {
		t.Fatalf("schedule ran %v, want the normal order", ss.ran)
	}
}

// TestNetworkSearchSetting: empty is off, true and false are read, anything
// else is refused with the setting's name.
func TestNetworkSearchSetting(t *testing.T) {
	for v, want := range map[string]bool{"": false, " ": false, "false": false, "true": true, " true ": true} {
		got, err := networkSearch(func(string) string { return v })
		if err != nil || got != want {
			t.Errorf("%q: %v %v, want %v", v, got, err, want)
		}
	}
	for _, v := range []string{"on", "yes", "2", "1", "0", "TRUE", "t", "False"} {
		if _, err := networkSearch(func(string) string { return v }); err == nil || !strings.HasPrefix(err.Error(), envNetworkSearch+":") {
			t.Errorf("%q: %v, want a refusal naming the setting", v, err)
		}
	}
	if err := checkSettings(func(n string) string {
		if n == envNetworkSearch {
			return "maybe"
		}
		return ""
	}); err == nil {
		t.Error("checkSettings took MEISCOPE_NETWORK_SEARCH=maybe")
	}
}

// TestHashingCollectorHoldsSmallBlockSearch (M-R1): a hashing collector, and
// one whose mode is not known, does not run a signed search of a /30 (a block
// that keeps fewer than 14 addresses); the same order runs when names are sent
// as they are.
func TestHashingCollectorHoldsSmallBlockSearch(t *testing.T) {
	for name, hashed := range map[string]func() bool{"hashed": func() bool { return true }, "mode unknown": nil} {
		t.Run(name, func(t *testing.T) {
			ss := newSearchSchedule(t, "10.20.0.0/24", freshAnswer)
			ss.search.hashed = hashed
			ss.runOnce(t)
			if _, ok := ss.next["search"]; ok || ss.search.lastAt != (time.Time{}) {
				t.Fatal("a /30 search was scheduled on a hashing collector")
			}
			if !slices.Contains(ss.ran, "normal") {
				t.Fatalf("schedule ran %v, want the normal order", ss.ran)
			}
		})
	}
	ss := newSearchSchedule(t, "10.20.0.0/24", freshAnswer)
	ss.runOnce(t)
	if _, ok := ss.next["search"]; !ok {
		t.Fatal("the /30 search was not scheduled on a collector that does not hash")
	}
}

// TestSearchPieceEndsAtResultLimit (M-R3): a piece whose kept results reach
// the byte limit takes no new contact (the runner reports paused), keeps every
// result it already has, sends them all and saves the position; the next piece
// goes on from there. Below the limit the runner is not paused.
func TestSearchPieceEndsAtResultLimit(t *testing.T) {
	ss := newSearchSchedule(t, "", freshAnswer)
	big := submit.Observation{
		Method: submit.MethodProbe, Outcome: submit.OutcomeCertSeen, Origin: submit.OriginSearch,
		ObservedAt: time.Unix(1, 0).UTC(), ServedChain: [][]byte{make([]byte, 64<<10)},
	}
	ss.search.maxKept = 3 * observationBytes(big)
	var pausedAfter []bool
	var emitted int
	ss.search.piece = func(_ context.Context, r *search.Runner, st search.State, emit func(submit.Observation) error) (search.State, search.Report, error) {
		pausedAfter = nil
		for !r.Paused() {
			if err := emit(big); err != nil {
				return st, search.Report{}, err
			}
			emitted++
			st.Step++
			pausedAfter = append(pausedAfter, r.Paused())
			if emitted > 10 {
				t.Fatal("the piece did not end at its result limit")
			}
		}
		return st, search.Report{Attempts: len(pausedAfter)}, nil
	}
	var delivered int
	ss.submit = func(_ context.Context, obs []submit.Observation) error {
		delivered += len(obs)
		return nil
	}
	sc := searchOrder(time.Now(), "search", time.Minute)
	ss.runSearch(context.Background(), &sc, time.Now())
	if !slices.Equal(pausedAfter, []bool{false, false, true}) {
		t.Fatalf("runner paused after each result: %v, want [false false true]", pausedAfter)
	}
	if delivered != 3 || len(ss.search.pending) != 0 {
		t.Fatalf("%d of 3 results sent, %d pending", delivered, len(ss.search.pending))
	}
	saved, err := search.Load(ss.search.path)
	if err != nil || saved.Step != 3 {
		t.Fatalf("position step %d (%v), want 3", saved.Step, err)
	}
	// The next piece starts with an empty count and goes on.
	ss.runSearch(context.Background(), &sc, time.Now())
	if delivered != 6 {
		t.Fatalf("the next piece sent %d results in all, want 6", delivered)
	}
}
