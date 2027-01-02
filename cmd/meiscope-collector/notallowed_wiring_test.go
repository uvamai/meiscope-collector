package main

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/health"
	"github.com/uvamai/meiscope-collector/internal/runner"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/search"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// TestLeftOutBlockNeverContacted: on a hashing collector, a /24 that the
// collector's own deny line brings to 1..13 addresses is left out: the
// search runner may contact none of its addresses, and the report counts it
// in blocks_left_out and its addresses in addresses_denied. Without hashing
// the same block is searched.
func TestLeftOutBlockNeverContacted(t *testing.T) {
	// 10.20.1.0/24 keeps .244 to .254 (11 addresses) after this deny line.
	const deny = "10.20.1.0/25,10.20.1.128/26,10.20.1.192/27,10.20.1.224/28,10.20.1.240/30"
	const id = "0b6f3a52-1c2d-4e5f-8a9b-0c1d2e3f4a5b"
	left, kept := netip.MustParseAddr("10.20.1.250"), netip.MustParseAddr("10.20.0.5")
	for _, hashed := range []bool{true, false} {
		ss := newSearchSchedule(t, deny, freshAnswer)
		ss.search.hashed = func() bool { return hashed }
		sc := searchOrder(time.Now(), id, time.Minute)
		sc.Search.Ranges = []string{"10.20.0.0/24", "10.20.1.0/24"}
		var leftOK, keptOK bool
		ss.search.piece = func(_ context.Context, r *search.Runner, st search.State, _ func(submit.Observation) error) (search.State, search.Report, error) {
			leftOK, keptOK = r.Contactable(left, 443), r.Contactable(kept, 443)
			st.Step++
			return st, search.Report{Attempts: 1}, nil
		}
		ss.runSearch(context.Background(), &sc, time.Now())
		if !keptOK {
			t.Fatalf("hashed %v: an allowed block may not be contacted", hashed)
		}
		if leftOK == hashed {
			t.Fatalf("hashed %v: an address of the left-out /24 contactable %v", hashed, leftOK)
		}
		got := ss.searchReports([]*scope.Scope{&sc})
		if len(got) != 1 {
			t.Fatalf("hashed %v: searches %+v", hashed, got)
		}
		want := 0
		if hashed {
			want = 1
		}
		if got[0].BlocksLeftOut != want {
			t.Fatalf("hashed %v: blocks_left_out %d, want %d", hashed, got[0].BlocksLeftOut, want)
		}
		if !hashed && got[0].Counts.AddressesDenied[1] != 243 {
			t.Fatalf("not hashed: addresses_denied %v, want 243 in the second range", got[0].Counts.AddressesDenied)
		}
		if hashed && got[0].Counts.AddressesDenied[0] != 254 {
			t.Fatalf("hashed: addresses_denied %v, want all 254 of the left-out block counted", got[0].Counts.AddressesDenied)
		}
	}
}

// TestSearchNotAllowedBySettings: a search the collector's own settings
// refuse whole still runs through the guarded dialer, which contacts nothing,
// and its report says not_allowed; the same order with no deny line does not.
// The order's own smallest-block rule (CheckHashedSearch) still applies beside it.
func TestSearchNotAllowedBySettings(t *testing.T) {
	ctx := context.Background()
	const id = "0b6f3a52-1c2d-4e5f-8a9b-0c1d2e3f4a5b"
	ss := newSearchSchedule(t, "10.20.0.0/30", freshAnswer)
	sc := searchOrder(time.Now(), id, time.Minute) // 10.20.0.0/30, all denied here
	// It still runs: the guarded dialer refuses every place (M5), nothing is
	// contacted, and the report names the state.
	if got := ss.pickSearches(ctx, []*scope.Scope{&sc}); len(got) != 1 {
		t.Fatalf("picked %d searches, want 1", len(got))
	}
	ss.search.piece = func(_ context.Context, _ *search.Runner, st search.State, _ func(submit.Observation) error) (search.State, search.Report, error) {
		return st, search.Report{}, nil
	}
	ss.runSearch(ctx, &sc, time.Now())
	if got := ss.searchReports([]*scope.Scope{&sc}); len(got) != 1 || got[0].State != "not_allowed" {
		t.Fatalf("searches %+v, want not_allowed", got)
	}
	open := newSearchSchedule(t, "", freshAnswer)
	open.search.piece = ss.search.piece
	open.runSearch(ctx, &sc, time.Now())
	if got := open.searchReports([]*scope.Scope{&sc}); len(got) != 1 || got[0].State == "not_allowed" {
		t.Fatalf("searches %+v: a search the settings allow is not_allowed", got)
	}
}

// TestHealthNotAllowedPart: the not_allowed part holds the states of the two
// local lines and, per scope, the positions the settings refuse: address
// targets judged without a scan, name targets from the last full scan (no
// lookup for the report). While the deny line is unreadable no scope is
// listed; with both lines ok and nothing refused the part is absent.
func TestHealthNotAllowedPart(t *testing.T) {
	ctx := context.Background()
	sc := &scope.Scope{
		ID: "0b6f3a52-1c2d-4e5f-8a9b-0c1d2e3f4a5b", TenantID: "tenant", Version: 3,
		Targets: []scope.Target{
			{Host: "10.1.2.3", Port: 443, Protocol: scope.ProtocolTLS},            // private, no allow line
			{Host: "inside.example.test", Port: 443, Protocol: scope.ProtocolTLS}, // resolves to a private address
			{Host: "169.254.169.254", Port: 443, Protocol: scope.ProtocolTLS},     // never contacted
		},
		Policy: scope.ScanPolicy{RatePer24: 10, Burst: 10, ConnectTimeoutSeconds: 1, CanaryPercent: 100},
	}
	rt := &enrolledRuntime{allowMissing: true, denyMissing: true, sched: newSchedule(nil, nil, nil, quietLog(), nil, nil, false)}
	rt.sched.run = runner.New(runner.Options{Logger: quietLog(), Resolver: fixedResolver{"inside.example.test": {netip.MustParseAddr("10.1.2.4")}}})
	if _, err := rt.sched.run.Run(ctx, sc, func(submit.Observation) {}); err != nil {
		t.Fatal(err)
	}
	na := rt.notAllowed([]*scope.Scope{sc})
	if na == nil || na.AllowLine != health.SettingMissing || na.DenyLine != health.SettingMissing || len(na.Scopes) != 1 {
		t.Fatalf("not_allowed %+v", na)
	}
	got := na.Scopes[0]
	if got.ScopeID != sc.ID || got.Version != 3 || got.Total != 3 ||
		!slices.Equal(got.NotInAllow, []int{0, 1}) || !slices.Equal(got.AlwaysRefused, []int{2}) || len(got.Denied) != 0 {
		t.Fatalf("scope entry %+v", got)
	}
	r := health.Report{SentAt: time.Now(), Version: "dev", Sender: health.Sender{State: "ok", Since: time.Now()}, Scans: health.Scans{State: "ok", Since: time.Now()}, NotAllowed: na}
	if err := health.Check(r); err != nil {
		t.Fatalf("the part breaks the contract: %v", err)
	}

	rt.denyErr = errors.New("bad line")
	if na := rt.notAllowed([]*scope.Scope{sc}); na == nil || na.DenyLine != health.SettingUnreadable || len(na.Scopes) != 0 {
		t.Fatalf("deny line unreadable: %+v", na)
	}
	ok := &enrolledRuntime{sched: newSchedule(nil, nil, nil, quietLog(), nil, nil, false)}
	if na := ok.notAllowed(nil); na != nil {
		t.Fatalf("both lines ok, nothing refused: %+v", na)
	}
}

type fixedResolver map[string][]netip.Addr

func (r fixedResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := r[host]; ok {
		return a, nil
	}
	return nil, errors.New("no such host")
}
