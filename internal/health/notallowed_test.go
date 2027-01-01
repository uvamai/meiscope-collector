package health_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/health"
	"github.com/uvamai/meiscope-collector/internal/submit/submittest"
)

func scopeID(i int) string { return fmt.Sprintf("0b6c3c1e-6f55-4f7e-9d2a-%012x", i) }

// refusals is a scope with positions 0..n-1 not contacted, the reasons taking
// turns, listed from the highest position down.
func refusals(i, n int) health.ScopeRefusals {
	sc := health.ScopeRefusals{ScopeID: scopeID(i), Version: 2, Total: n}
	words := []string{health.ReasonDenied, health.ReasonAlwaysRefused, health.ReasonNotInAllow}
	for p := n - 1; p >= 0; p-- {
		sc.Refused = append(sc.Refused, health.Refused{Position: p, Reason: words[p%3]})
	}
	return sc
}

func positions(s health.NotAllowedScope) int {
	return len(s.Denied) + len(s.AlwaysRefused) + len(s.NotInAllow)
}

// TestNotAllowedIsAbsentWhenNothingToSay: both lines read and nothing refused
// means no not_allowed part; a missing line alone is reported.
func TestNotAllowedIsAbsentWhenNothingToSay(t *testing.T) {
	if n := health.BuildNotAllowed("ok", "ok", []health.ScopeRefusals{{ScopeID: scopeA, Version: 1}}); n != nil {
		t.Fatalf("not_allowed = %+v, want absent", n)
	}
	n := health.BuildNotAllowed("missing", "ok", nil)
	if n == nil || n.AllowLine != "missing" || len(n.Scopes) != 0 {
		t.Fatalf("not_allowed = %+v, want the missing allow line", n)
	}
}

// TestNotAllowedSortsReasonsIntoTheirLists: each position goes into the list of
// its reason, in rising order, once; a word that is not a reason is left out,
// total stays.
func TestNotAllowedSortsReasonsIntoTheirLists(t *testing.T) {
	sc := health.ScopeRefusals{ScopeID: scopeA, Version: 4, Total: 6, Refused: []health.Refused{
		{Position: 5, Reason: health.ReasonNotInAllow},
		{Position: 0, Reason: health.ReasonDenied},
		{Position: 3, Reason: health.ReasonDenied},
		{Position: 1, Reason: health.ReasonAlwaysRefused},
		{Position: 3, Reason: health.ReasonNotInAllow},
		{Position: 4, Reason: "other"},
	}}
	n := health.BuildNotAllowed("ok", "ok", []health.ScopeRefusals{sc})
	got := n.Scopes[0]
	if !slices.Equal(got.Denied, []int{0, 3}) || !slices.Equal(got.AlwaysRefused, []int{1}) ||
		!slices.Equal(got.NotInAllow, []int{5}) || got.Total != 6 || got.Version != 4 {
		t.Fatalf("scope = %+v", got)
	}
	if err := health.Check(withNotAllowed(n)); err != nil {
		t.Fatal(err)
	}
}

// TestNotAllowedUnreadableDenyLineListsNoScope: while the deny line cannot be
// read nothing is contacted at all, so no scope is listed.
func TestNotAllowedUnreadableDenyLineListsNoScope(t *testing.T) {
	n := health.BuildNotAllowed("ok", "unreadable", []health.ScopeRefusals{refusals(1, 3)})
	if n == nil || len(n.Scopes) != 0 || n.ScopesLeftOut != 0 {
		t.Fatalf("not_allowed = %+v", n)
	}
	if err := health.Check(withNotAllowed(n)); err != nil {
		t.Fatal(err)
	}
}

// TestNotAllowedKeepsWithinItsLimits: at most 32 scopes (by id, the rest in
// scopes_left_out), at most 100 positions each and MaxPositionsInReport in
// all, the lowest positions first; total is never cut.
func TestNotAllowedKeepsWithinItsLimits(t *testing.T) {
	var scopes []health.ScopeRefusals
	for i := 40; i > 0; i-- {
		scopes = append(scopes, refusals(i, 150))
	}
	scopes = append(scopes, health.ScopeRefusals{ScopeID: scopeID(99), Version: 1}) // nothing refused
	n := health.BuildNotAllowed("ok", "ok", scopes)
	if len(n.Scopes) != 32 || n.ScopesLeftOut != 8 {
		t.Fatalf("scopes = %d, left out %d; want 32 and 8", len(n.Scopes), n.ScopesLeftOut)
	}
	all := 0
	for i, s := range n.Scopes {
		if s.ScopeID != scopeID(i+1) || s.Total != 150 {
			t.Fatalf("scopes[%d] = %s total %d", i, s.ScopeID, s.Total)
		}
		p := positions(s)
		if p > 100 {
			t.Fatalf("scopes[%d] lists %d positions", i, p)
		}
		if p > 0 && slices.Max(slices.Concat(s.Denied, s.AlwaysRefused, s.NotInAllow)) != p-1 {
			t.Fatalf("scopes[%d]: not the lowest positions", i)
		}
		all += p
	}
	if all != health.MaxPositionsInReport {
		t.Fatalf("positions in all = %d, want %d", all, health.MaxPositionsInReport)
	}
	if err := health.Check(withNotAllowed(n)); err != nil {
		t.Fatal(err)
	}
}

// TestLargestReportFitsWithinItsSize: two searches of 32 ranges with numbers
// as long as the sums allow, and a not_allowed part as large as
// BuildNotAllowed makes it with five-digit positions, still encode within
// MaxBytes and match the contract.
func TestLargestReportFitsWithinItsSize(t *testing.T) {
	var scopes []health.ScopeRefusals
	words := []string{health.ReasonDenied, health.ReasonAlwaysRefused, health.ReasonNotInAllow}
	for i := range 40 {
		sc := health.ScopeRefusals{ScopeID: scopeID(i), Version: 9007199254740991, Total: 20000}
		for p := 10000; p < 20000; p++ {
			sc.Refused = append(sc.Refused, health.Refused{Position: p, Reason: words[p%3]})
		}
		scopes = append(scopes, sc)
	}
	r := full()
	r.NotAllowed = health.BuildNotAllowed("unreadable", "missing", scopes)
	fill := func(n int) []int {
		l := make([]int, 32)
		for i := range l {
			l[i] = n
		}
		return l
	}
	// Per range: 8192 planned (32 x 8192 = 262144), 8190 tried as six
	// results of 1365, 2048 of each address list (32 x 2048 = 65536) and
	// 32768 names left out (32 x 32768 = 1048576).
	c := health.Counts{
		Planned: fill(8192), Tried: fill(8190), Certificates: fill(1365), TLSWithoutCertificate: fill(1365),
		OpenWithoutTLS: fill(1365), Refused: fill(1365), NoAnswer: fill(1365), OwnErrors: fill(1365),
		NameAttempts: fill(0), NamesLeftOut: fill(32768),
		AddressesAnswered: fill(2048), AddressesExcluded: fill(2048), AddressesDenied: fill(2048), KnownSilent: fill(2048),
	}
	start, end := t0.Add(-999*time.Hour), t0.Add(-998*time.Hour)
	r.Searches = []health.Search{
		{
			ScopeID: scopeA, Version: 9007199254740991, State: "stopped", StopReason: "cannot_reach_network", StartedAt: &start, Counts: c,
			BlocksTooSmall: 288, BlocksMostlySilent: 288, BlocksSkipped: 288, BlocksLeftOut: 288,
		},
		{
			ScopeID: scopeB, Version: 9007199254740991, State: "finished_incomplete", StartedAt: &start, EndedAt: &end, Counts: c,
			BlocksTooSmall: 288, BlocksMostlySilent: 288, BlocksSkipped: 288, BlocksLeftOut: 288,
		},
	}
	b, err := health.Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("largest report: %d bytes of %d", len(b), health.MaxBytes)
	spec, err := submittest.LoadSpec(submittest.SpecPath())
	if err != nil {
		t.Fatal(err)
	}
	if err := spec.Validate("HealthReport", b); err != nil {
		t.Fatal(err)
	}
}

func withNotAllowed(n *health.NotAllowed) health.Report {
	r := minimal()
	r.NotAllowed = n
	return r
}
