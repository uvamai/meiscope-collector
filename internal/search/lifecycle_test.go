package search

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// twoCands returns two health-check candidates on two addresses.
func twoCands(a []netip.Addr) []Endpoint {
	return []Endpoint{{Addr: a[0], Port: 443}, {Addr: a[1], Port: 443}}
}

// TestPaddingSpreadsEmptyPlaces: between its first and last address a short
// block must not leave one long run of empty places, so the order must not
// show which block is short.
func TestPaddingSpreadsEmptyPlaces(t *testing.T) {
	addrs := Addresses([]netip.Prefix{mustPrefix("10.20.0.0/24"), mustPrefix("10.20.1.0/28"), mustPrefix("10.20.2.0/28")}, nil)
	for s := range 5 {
		sec := fixedSecret()
		sec[0] = byte(s)
		o := NewOrder(sec, addrs)
		for _, bi := range []int{1, 2} {
			gap, cur, at := 0, 0, 0
			for i, a := range o.blocks[bi].addrs {
				if a.IsValid() {
					cur = 0
				} else if cur++; cur > gap {
					gap, at = cur, i
				}
			}
			t.Logf("secret %d block %d: longest run of empty places %d of %d, ends at %d", s, bi, gap, o.longest, at)
			if gap > 200 {
				t.Errorf("all %d empty places lie together", gap)
			}
		}
	}
}

// TestPausedOrCancelledDuringSeedReaskIsNotSilence: a pause or a shutdown
// during seeding or re-asking the pool must end the piece and decide nothing,
// not stop the search as if no server answered.
func TestPausedOrCancelledDuringSeedReaskIsNotSilence(t *testing.T) {
	addrs := addrsN(8)
	for _, c := range []string{"seed paused", "seed cancelled", "reask paused", "reask cancelled"} {
		clk := clock.NewFake(t0())
		ctx, cancel := context.WithCancel(context.Background())
		o := mk(clk, func(context.Context, netip.Addr, int) ProbeOutcome {
			return ProbeOutcome{Outcome: submit.OutcomeCertSeen}
		})
		st := State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true}
		if c[:4] == "seed" {
			o.HealthCandidates = twoCands(addrs)
		} else {
			st.Pool, st.PoolPorts, st.HealthLastCheck = addrs[:2], map[netip.Addr][]int{addrs[0]: {443}, addrs[1]: {443}}, t0().Add(-2*time.Hour)
		}
		if c[len(c)-6:] == "paused" {
			o.Paused = func() bool { return true }
		} else {
			// The service stops while the first of the known servers is asked.
			o.Probe = func(context.Context, netip.Addr, int) ProbeOutcome {
				cancel()
				return ProbeOutcome{Outcome: submit.OutcomeTimeout}
			}
		}
		st, rep, _ := newRunner(o, fixedSecret(), addrs, []int{443}).Run(ctx, st)
		cancel()
		if st.Stopped {
			t.Errorf("%s: stopped until a person continues, text %q", c, rep.Text)
		}
	}
}

// TestPauseThatBeginsDuringSeedIsNotSilence: a pause that begins while the
// first known server is asked ends the first health check and decides
// nothing; the next one is not asked, and the search is not stopped.
func TestPauseThatBeginsDuringSeedIsNotSilence(t *testing.T) {
	addrs := addrsN(8)
	paused, asked := false, 0
	o := mk(clock.NewFake(t0()), func(context.Context, netip.Addr, int) ProbeOutcome {
		asked++
		paused = true
		return ProbeOutcome{Outcome: submit.OutcomeTimeout}
	})
	o.HealthCandidates = twoCands(addrs)
	o.Paused = func() bool { return paused }
	st := State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true}
	st, rep, _ := newRunner(o, fixedSecret(), addrs, []int{443}).Run(context.Background(), st)
	if st.Stopped || rep.Text == noKnownServersText || asked != 1 {
		t.Fatalf("stopped %t, text %q, asked %d", st.Stopped, rep.Text, asked)
	}
}

// TestOwnErrorsDuringSeedReaskAreNotSilence: an own-side error during seeding
// or re-asking is not a silence, so it must not stop the search with the
// "no known server answers" text, and it must be counted.
func TestOwnErrorsDuringSeedReaskAreNotSilence(t *testing.T) {
	addrs := addrsN(8)
	own := func(context.Context, netip.Addr, int) ProbeOutcome { return ProbeOutcome{OwnError: true} }
	o := mk(clock.NewFake(t0()), own)
	o.HealthCandidates = twoCands(addrs)
	_, rep, _ := newRunner(o, fixedSecret(), addrs, []int{443}).Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs})
	if rep.Text == noKnownServersText {
		t.Errorf("seed: own errors reported as %q, own errors counted %d", rep.Text, rep.OwnErrors)
	}
	st := State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true, Pool: addrs[:2], PoolPorts: map[netip.Addr][]int{addrs[0]: {443}, addrs[1]: {443}}, HealthLastCheck: t0().Add(-2 * time.Hour)}
	_, rep, _ = newRunner(o, fixedSecret(), addrs, []int{443}).Run(context.Background(), st)
	if rep.Stopped && rep.OwnErrors == 0 {
		t.Errorf("re-ask: own errors counted as silent, stopped, text %q, own errors %d", rep.Text, rep.OwnErrors)
	}
}

// TestTrialStopsWhenHalfAreOwnErrors: when more than half of the trial's
// attempts are own-side errors the search stops, whatever the number.
func TestTrialStopsWhenHalfAreOwnErrors(t *testing.T) {
	addrs := addrsN(200)
	clk := clock.NewFake(t0())
	r := newRunner(mk(clk, func(context.Context, netip.Addr, int) ProbeOutcome { return ProbeOutcome{OwnError: true} }), fixedSecret(), addrs, []int{443, 636, 8443, 9443, 5061})
	st, rep, _ := r.Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs})
	wantStopReason(t, st, StopCannotReachNetwork)
	if !st.Stopped {
		t.Errorf("trial of %d, own errors %d: not stopped, wait begins %v", r.trialSize(), rep.OwnErrors, !st.TrialWaitUntil.IsZero())
	}
}

// TestRecontactOwnErrorsStop: twenty own-side errors in a row in the trial's
// re-contact stop the search.
func TestRecontactOwnErrorsStop(t *testing.T) {
	addrs := addrsN(200)
	clk := clock.NewFake(t0())
	n := 0
	r := newRunner(mk(clk, func(context.Context, netip.Addr, int) ProbeOutcome { n++; return ProbeOutcome{OwnError: true} }), fixedSecret(), addrs, []int{443})
	st := State{Secret: fixedSecret(), Addresses: addrs, HealthLastCheck: t0(), TrialAnswered: []netip.Addr{addrs[0], addrs[1]}, TrialAnsweredTotal: 2, TrialWaitUntil: t0().Add(-time.Second), TrialSilent: map[netip.Addr]time.Time{}}
	for range 100 {
		st, _, _ = r.Run(context.Background(), st)
		clk.Advance(30 * time.Second)
	}
	wantStopReason(t, st, StopCannotReachNetwork)
	if !st.Stopped {
		t.Errorf("re-contact: %d own errors in a row, not stopped", n)
	}
}

// TestSeedStopsAtOrderEnd: when the order's own end passes during the seeding
// of the health check, no further contact is made.
func TestSeedStopsAtOrderEnd(t *testing.T) {
	addrs := addrsN(100)
	clk := clock.NewFake(t0())
	end := t0().Add(20 * time.Second)
	late := 0
	var last time.Time
	o := mk(clk, func(context.Context, netip.Addr, int) ProbeOutcome {
		if clk.Now().After(end) {
			late++
			last = clk.Now()
		}
		_ = clk.Sleep(context.Background(), 5*time.Second)
		return ProbeOutcome{Outcome: submit.OutcomeTimeout}
	})
	o.NotAfter = end
	for i := range 50 {
		o.HealthCandidates = append(o.HealthCandidates, Endpoint{Addr: addrs[i], Port: 443})
	}
	_, rep, _ := newRunner(o, fixedSecret(), addrs, []int{443}).Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs})
	if late > 0 {
		t.Errorf("%d contacts after the order's end, the last %v late; expired=%v text %q", late, last.Sub(end), rep.Expired, rep.Text)
	}
}

// TestHealthCheckSkipsExcludedPort: a port taken out of the order is never
// asked by the health check.
func TestHealthCheckSkipsExcludedPort(t *testing.T) {
	addrs := addrsN(100)
	clk := clock.NewFake(t0())
	n := 0
	o := mk(clk, func(_ context.Context, _ netip.Addr, p int) ProbeOutcome {
		if p == 443 {
			n++
		}
		return ProbeOutcome{Outcome: submit.OutcomeCertSeen}
	})
	o.SkipPorts = map[int]bool{443: true}
	st := State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true, Pool: addrs[:4], PoolPorts: map[netip.Addr][]int{addrs[0]: {443}, addrs[1]: {443}, addrs[2]: {443}, addrs[3]: {443}}, HealthLastCheck: t0().Add(-5 * time.Minute)}
	_, _, _ = newRunner(o, fixedSecret(), addrs, []int{443, 636}).Run(context.Background(), st)
	if n > 0 {
		t.Errorf("port 443 was taken out of the order: %d contacts by the health check", n)
	}
}

// TestCrashInTrialIsCounted: a crash at the first trial contact is counted on
// disk before the contact, so a crash loop stops the search.
func TestCrashInTrialIsCounted(t *testing.T) {
	addrs := addrsN(200)
	n := 0
	disk := State{Secret: fixedSecret(), Addresses: addrs}
	for range 10 {
		func() {
			defer func() { _ = recover() }()
			o := mk(clock.NewFake(t0()), func(context.Context, netip.Addr, int) ProbeOutcome { n++; panic("crash") })
			o.Save = func(s State) error { disk = s; return nil }
			disk, _, _ = newRunner(o, fixedSecret(), addrs, []int{443}).Run(context.Background(), disk)
		}()
	}
	if n > 2 {
		t.Errorf("crash at the first trial contact, 10 starts: %d contacts, count on disk %d, stopped %v", n, disk.StartsWithoutProgress, disk.Stopped)
	}
}

// TestAddedRangeAfterUnfinishedSearch: a range added while a search was not
// finished (its order expired or was replaced) is not refused for ever; a new
// search starts at the earliest a day after the last start.
func TestAddedRangeAfterUnfinishedSearch(t *testing.T) {
	old := []netip.Prefix{mustPrefix("10.0.0.0/24")}
	nw := []netip.Prefix{old[0], mustPrefix("10.0.1.0/24")}
	st := State{Ranges: old, Ports: []int{443}, Secret: fixedSecret(), Addresses: addrsN(8), Step: 3, LastStart: t0(), OrderID: "old-order"}
	// A new order 30 days later starts a new search (the old order is gone).
	next, err := Start(st, nil, nw, []int{443}, addrsN(9), t0().Add(30*24*time.Hour), "new-order")
	if err != nil {
		t.Errorf("range added at step 3 of 8, 30 days after the start: %v", err)
	}
	if next.Secret == [32]byte{} || next.TrialPassed {
		t.Errorf("the new search did not start fresh: %+v", next)
	}
	// Within a day of the last start it is still refused.
	if _, err := Start(st, nil, nw, []int{443}, addrsN(9), t0().Add(time.Hour), "new-order"); !errors.Is(err, ErrIntervalNotPassed) {
		t.Errorf("a new search an hour after the last start: %v, want ErrIntervalNotPassed", err)
	}
	// The same order, still running, is refused.
	if _, err := Start(st, nil, nw, []int{443}, addrsN(9), t0().Add(30*24*time.Hour), "old-order"); !errors.Is(err, ErrSearchRunning) {
		t.Errorf("the same order, still running: %v, want ErrSearchRunning", err)
	}
}
