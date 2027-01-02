package search

import (
	"context"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/runner"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// TestHealthClockSetBack: a clock set back must not skip the health check for
// a day while the search goes on.
func TestHealthClockSetBack(t *testing.T) {
	clk := clock.NewFake(t0())
	var asked []netip.Addr
	o := mk(clk, func(_ context.Context, a netip.Addr, _ int) ProbeOutcome {
		asked = append(asked, a)
		return ProbeOutcome{Outcome: submit.OutcomeTimeout}
	})
	a1, a2 := addr("10.20.0.1"), addr("10.20.1.1")
	st := State{
		Secret: fixedSecret(), Addresses: addrsN(8), TrialPassed: true,
		Pool:      []netip.Addr{a1, a2},
		PoolPorts: map[netip.Addr][]int{a1: {443}, a2: {443}},
		// The clock was set back a day: the last check is in the future.
		HealthLastCheck: t0().Add(24 * time.Hour),
	}
	_, _, _ = newRunner(o, fixedSecret(), addrsN(8), []int{443}).Run(context.Background(), st)
	if len(asked) == 0 {
		t.Fatal("clock set back a day: the health check did not run")
	}
}

// TestTrialSampleNotRepeated: the trial's sample is not contacted a second time
// in the search proper.
func TestTrialSampleNotRepeated(t *testing.T) {
	addrs := make([]netip.Addr, 1000)
	for i := range 1000 {
		addrs[i] = netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1})
	}
	sample := NewOrder(fixedSecret(), addrs).Addresses()[:10]
	clk := clock.NewFake(t0())
	seen := map[netip.Addr]int{}
	r := newRunner(mk(clk, func(_ context.Context, a netip.Addr, _ int) ProbeOutcome {
		seen[a]++
		return ProbeOutcome{Outcome: submit.OutcomeCertSeen}
	}), fixedSecret(), addrs, []int{443})
	st, _, _ := r.Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs})
	clk.Advance(TrialWait)
	_, _, err := r.Run(context.Background(), st)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range sample {
		if seen[a] > 2 {
			t.Fatalf("sample address %v contacted %d times, want at most 2 (trial + re-contact)", a, seen[a])
		}
	}
}

// TestPauseStopsSearch: a pause reaches a search; it contacts nothing.
func TestPauseStopsSearch(t *testing.T) {
	addrs := addrsN(8)
	clk := clock.NewFake(t0())
	paused := false
	n := 0
	o := baseOptions(clk, func(context.Context, netip.Addr, int) ProbeOutcome {
		n++
		return ProbeOutcome{Outcome: submit.OutcomeRefused}
	}, &obsSink{})
	o.Pacing = runner.NewSharedPacer(clk)
	o.Paused = func() bool { return paused }
	r := newRunner(o, fixedSecret(), addrs, []int{443})
	paused = true
	if _, _, err := r.Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true}); err != nil {
		t.Fatal(err)
	}
	if n > 0 {
		t.Fatalf("a paused search made %d contacts", n)
	}
}

// TestPoolPortsSurviveRoundTrip: the ports the pool answered at are saved and
// loaded with the position.
func TestPoolPortsSurviveRoundTrip(t *testing.T) {
	a := addr("10.20.0.1")
	s := State{Pool: []netip.Addr{a}, PoolPorts: map[netip.Addr][]int{a: {443, 636}}}
	path := filepath.Join(t.TempDir(), "search.json")
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.PoolPorts[a], []int{443, 636}) {
		t.Fatalf("pool ports lost: %v", got.PoolPorts)
	}
}
