package main

import (
	"context"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/search"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// TestEnrolledRuntimeSearchWiring (Sentinel S-R5): the switch and the
// collector's own mode reach the schedule through newEnrolledRuntime, not
// through a stand-in. Setting unset: no search. On, with no mode yet or a
// hashing mode: a /30 order is held. On, clear mode: it runs.
func TestEnrolledRuntimeSearchWiring(t *testing.T) {
	ctx := context.Background()
	small := searchOrder(time.Now(), "search", time.Minute) // a /30: too small for a hashing collector
	kept := func(rt *enrolledRuntime) bool {
		return len(rt.sched.pickSearches(ctx, []*scope.Scope{&small})) == 1
	}
	withMode := func(rt *enrolledRuntime, p privacy.Policy) {
		rt.readMode = func(context.Context) (privacy.Policy, error) { return p, nil }
		if !rt.loadMode(ctx) {
			t.Fatal("the mode could not be loaded")
		}
	}
	runtimeWith := func(search string) *enrolledRuntime {
		f := newEnrolledFixture(t, clock.NewFake(time.Now().Truncate(time.Second)), 0)
		if search != "" {
			f.env[envNetworkSearch] = search
		}
		return f.runtime(t, platform.Config{})
	}

	rt := runtimeWith("")
	withMode(rt, privacy.Full())
	if !rt.sched.search.off || kept(rt) {
		t.Fatal("setting unset: a search order would run")
	}

	rt = runtimeWith("true")
	if rt.sched.search.off {
		t.Fatal("setting true: the schedule has the search off")
	}
	if !rt.sched.isHashed() || kept(rt) {
		t.Fatal("no mode yet: the /30 order is not held (an unknown mode must count as hashed)")
	}
	withMode(rt, hashingPolicy(t))
	if !rt.sched.isHashed() || kept(rt) {
		t.Fatal("hashing mode: the /30 order is not held")
	}

	rt = runtimeWith("true")
	withMode(rt, privacy.Full())
	if rt.sched.isHashed() || !kept(rt) {
		t.Fatal("clear mode: the /30 order is held")
	}
}

// TestFinishedSearchKeptInTheCollectorsMode (Sentinel S-R5, searchrun.go): a
// search that ends on a hashing collector is kept with one number per list.
func TestFinishedSearchKeptInTheCollectorsMode(t *testing.T) {
	for _, hashed := range []bool{true, false} {
		ss := newSearchSchedule(t, "", freshAnswer)
		ss.search.hashed = func() bool { return hashed }
		sc := searchOrder(time.Now(), "search", time.Minute)
		sc.Search.Ranges = []string{"10.20.0.0/28", "10.20.1.0/28"}
		ss.search.piece = func(_ context.Context, _ *search.Runner, st search.State, _ func(submit.Observation) error) (search.State, search.Report, error) {
			st.Secret = [32]byte{} // the search ran to its end
			return st, search.Report{}, nil
		}
		ss.runSearch(context.Background(), &sc, time.Now())
		st, err := search.Load(ss.search.path)
		if err != nil || st.Finished == nil {
			t.Fatalf("hashed %v: no finished search kept (%v)", hashed, err)
		}
		want := 2
		if hashed {
			want = 1
		}
		if n := len(st.Finished.Report.Counts.Planned); n != want {
			t.Fatalf("hashed %v: kept with %d numbers per list, want %d", hashed, n, want)
		}
	}
}

// TestHealthSearchesInTheCollectorsModeNow (S-R7): a search report kept with
// one number per range while hashing was off goes out as one number for the
// whole search once the collector hashes, both while the collector holds the
// order and after the order is gone. This covers the mode the health report
// passes to search.ReportInputFrom and to OneNumber.
func TestHealthSearchesInTheCollectorsModeNow(t *testing.T) {
	ss := newSearchSchedule(t, "", freshAnswer)
	hashed := false
	ss.search.hashed = func() bool { return hashed }
	const id = "0b6f3a52-1c2d-4e5f-8a9b-0c1d2e3f4a5b" // the core issues uuids
	sc := searchOrder(time.Now(), id, time.Minute)
	sc.Search.Ranges = []string{"10.20.0.0/28", "10.20.1.0/28"}
	ss.search.piece = func(_ context.Context, _ *search.Runner, st search.State, _ func(submit.Observation) error) (search.State, search.Report, error) {
		st.Secret = [32]byte{} // the search ran to its end
		return st, search.Report{}, nil
	}
	ss.runSearch(context.Background(), &sc, time.Now())
	if got := ss.searchReports([]*scope.Scope{&sc}); len(got) == 0 || len(got[0].Counts.Planned) != 2 {
		t.Fatalf("not hashing: want the kept report per range, got %+v", got)
	}
	hashed = true
	for _, c := range []struct {
		name string
		held []*scope.Scope
	}{{"order held", []*scope.Scope{&sc}}, {"order gone", nil}} {
		got := ss.searchReports(c.held)
		if len(got) == 0 {
			t.Fatalf("%s: no search reported", c.name)
		}
		for _, s := range got {
			if n := len(s.Counts.Planned); n != 1 {
				t.Fatalf("%s: a hashing collector sends %d numbers per list, want 1", c.name, n)
			}
		}
	}
}
