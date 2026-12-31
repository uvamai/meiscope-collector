package search

import (
	"context"
	"net/netip"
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
