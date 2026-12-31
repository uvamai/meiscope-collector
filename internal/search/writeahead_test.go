package search

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// TestCrashNeverContactsAPlaceTwice (S6): the process dies in the middle of a
// piece (the run is cut off at contact 100 and its returned state is thrown
// away, as a crash would). The next run starts from what is on disk. Every
// contacted place was already behind the position on disk when it was
// contacted, so no place is contacted twice; at most ReserveAhead are left out.
func TestCrashNeverContactsAPlaceTwice(t *testing.T) {
	addrs := addrsN(250)
	ports := []int{443}
	clk := clock.NewFake(time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC))
	contacts := map[netip.Addr]int{}
	var onDisk State
	var saved bool
	ctx, crash := context.WithCancel(context.Background())
	n := 0
	o := baseOptions(clk, func(_ context.Context, a netip.Addr, _ int) ProbeOutcome {
		contacts[a]++
		if !saved || onDisk.Step <= stepOf(t, addrs, a) {
			t.Fatalf("place %v contacted while the position on disk (step %d) is not past it", a, onDisk.Step)
		}
		n++
		if n == 100 {
			crash()
		}
		return ProbeOutcome{Outcome: submit.OutcomeRefused}
	}, &obsSink{})
	o.Save = func(st State) error { onDisk, saved = st, true; return nil }
	start := State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true}
	_, _, _ = newRunner(o, fixedSecret(), addrs, ports).Run(ctx, start) // the crash: its state is lost

	after := onDisk
	_, _, err := newRunner(o, fixedSecret(), addrs, ports).Run(context.Background(), after)
	if err != nil {
		t.Fatal(err)
	}
	left := 0
	for _, a := range addrs {
		switch contacts[a] {
		case 0:
			left++
		case 1:
		default:
			t.Fatalf("place %v contacted %d times", a, contacts[a])
		}
	}
	if left == 0 || left > ReserveAhead {
		t.Fatalf("%d places left out by the crash, want 1..%d", left, ReserveAhead)
	}
}

// stepOf is the sweep index of a in the order (one port).
func stepOf(t *testing.T, addrs []netip.Addr, a netip.Addr) int {
	t.Helper()
	for i, b := range NewOrder(fixedSecret(), addrs).Addresses() {
		if b == a {
			return i
		}
	}
	t.Fatalf("%v not in the order", a)
	return -1
}

// TestCrashInTrialNeverContactsAPlaceTwice (S6, M2): the trial sample is
// written ahead like the sweep. The process dies after 70 trial contacts (past
// the first reservation); the next run goes on from what is on disk and no
// place of the sample is contacted twice.
func TestCrashInTrialNeverContactsAPlaceTwice(t *testing.T) {
	addrs := addrsN(2000)
	ports := []int{443, 8443, 636, 993, 995, 465}
	clk := clock.NewFake(time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC))
	contacts := map[netip.AddrPort]int{}
	var onDisk State
	var saved bool
	ctx, crash := context.WithCancel(context.Background())
	n := 0
	o := baseOptions(clk, func(_ context.Context, a netip.Addr, p int) ProbeOutcome {
		contacts[netip.AddrPortFrom(a, uint16(p))]++ //nolint:gosec // test ports
		n++
		if n == 70 {
			crash()
		}
		return ProbeOutcome{Outcome: submit.OutcomeRefused}
	}, &obsSink{})
	o.Save = func(st State) error { onDisk, saved = st, true; return nil }
	r1 := newRunner(o, fixedSecret(), addrs, ports)
	trial := r1.trialSize()
	if trial <= ReserveAhead+10 {
		t.Fatalf("trial of %d places is too small for the test", trial)
	}
	start := State{Secret: fixedSecret(), Addresses: addrs}
	_, _, _ = r1.Run(ctx, start) // the crash: its state is lost
	if !saved || onDisk.TrialStep < 70 {
		t.Fatalf("trial position on disk is %d after 70 contacts: not written ahead", onDisk.TrialStep)
	}
	after := onDisk
	after.StartsWithoutProgress = 0
	_, _, err := newRunner(o, fixedSecret(), addrs, ports).Run(context.Background(), after)
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for p, c := range contacts {
		if c > 1 {
			t.Fatalf("trial place %v contacted %d times", p, c)
		}
		total += c
	}
	if left := trial - total; left < 1 || left > ReserveAhead {
		t.Fatalf("%d trial places left out by the crash, want 1..%d", left, ReserveAhead)
	}
}

// TestCrashBetweenSecondLooksKeepsOneLookPerInterval (S6, S2): the trial's
// second looks are written ahead. The process dies after two looks; the next
// run starts at once from what is on disk and no address is looked at twice
// within SilenceMin.
func TestCrashBetweenSecondLooksKeepsOneLookPerInterval(t *testing.T) {
	addrs := addrsN(5)
	clk := clock.NewFake(time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC))
	looks := map[netip.Addr][]time.Time{}
	var onDisk State
	ctx, crash := context.WithCancel(context.Background())
	n := 0
	o := baseOptions(clk, func(_ context.Context, a netip.Addr, _ int) ProbeOutcome {
		looks[a] = append(looks[a], clk.Now())
		n++
		if n == 2 {
			crash()
		}
		return ProbeOutcome{Outcome: submit.OutcomeRefused}
	}, &obsSink{})
	o.Save = func(st State) error { onDisk = st; return nil }
	start := State{
		Secret: fixedSecret(), Addresses: addrs,
		TrialAnswered: slices.Clone(addrs), TrialAnsweredTotal: len(addrs),
		TrialSilent:     map[netip.Addr]time.Time{},
		TrialWaitUntil:  clk.Now().Add(-time.Minute),
		HealthLastCheck: clk.Now(),
	}
	_, _, _ = newRunner(o, fixedSecret(), addrs, []int{443}).Run(ctx, start) // the crash
	_, _, err := newRunner(o, fixedSecret(), addrs, []int{443}).Run(context.Background(), onDisk)
	if err != nil {
		t.Fatal(err)
	}
	if n < 3 {
		t.Fatalf("only %d looks: the run after the crash looked at nothing", n)
	}
	for a, ts := range looks {
		for i := 1; i < len(ts); i++ {
			if ts[i].Sub(ts[i-1]) < SilenceMin {
				t.Fatalf("%v looked at twice within %v (%v apart)", a, SilenceMin, ts[i].Sub(ts[i-1]))
			}
		}
	}
}

// TestCrashInSeedingNeverAsksACandidateTwice (S6, S2): the seeding marks
// its candidates on disk before the first contact. The process dies after two
// seeding contacts; the next run, seeding again and sweeping, contacts no
// place twice.
func TestCrashInSeedingNeverAsksACandidateTwice(t *testing.T) {
	addrs := addrsN(10)
	clk := clock.NewFake(time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC))
	contacts := map[netip.Addr]int{}
	var onDisk State
	ctx, crash := context.WithCancel(context.Background())
	n := 0
	o := baseOptions(clk, func(_ context.Context, a netip.Addr, _ int) ProbeOutcome {
		contacts[a]++
		n++
		if n == 2 {
			crash()
		}
		return ProbeOutcome{Outcome: submit.OutcomeCertSeen}
	}, &obsSink{})
	o.Save = func(st State) error { onDisk = st; return nil }
	for _, a := range addrs[:4] {
		o.HealthCandidates = append(o.HealthCandidates, Endpoint{Addr: a, Port: 443})
	}
	start := State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true}
	_, _, _ = newRunner(o, fixedSecret(), addrs, []int{443}).Run(ctx, start) // the crash
	if onDisk.Secret == [32]byte{} {
		t.Fatal("nothing on disk before the first contact")
	}
	_, _, err := newRunner(o, fixedSecret(), addrs, []int{443}).Run(context.Background(), onDisk)
	if err != nil {
		t.Fatal(err)
	}
	for a, c := range contacts {
		if c > 1 {
			t.Fatalf("place %v contacted %d times", a, c)
		}
	}
}
