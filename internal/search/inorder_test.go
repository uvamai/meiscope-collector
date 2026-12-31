package search

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// TestTakenOutAddressNeverContacted (M1): an address the current order no
// longer holds (SkipAddrs) is contacted in no phase: trial, sweep or seeding.
func TestTakenOutAddressNeverContacted(t *testing.T) {
	addrs := addrsN(40)
	out := addrs[7]
	clk := clock.NewFake(time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC))
	contacts := map[netip.Addr]int{}
	o := baseOptions(clk, func(_ context.Context, a netip.Addr, _ int) ProbeOutcome {
		contacts[a]++
		return ProbeOutcome{Outcome: submit.OutcomeCertSeen}
	}, &obsSink{})
	o.SkipAddrs = map[netip.Addr]bool{out: true}
	o.HealthCandidates = []Endpoint{{Addr: out, Port: 443}, {Addr: addrs[1], Port: 443}}
	st := State{Secret: fixedSecret(), Addresses: addrs}
	for range 5 { // trial, wait, second look, sweep
		var err error
		st, _, err = newRunner(o, fixedSecret(), addrs, []int{443}).Run(context.Background(), st)
		if err != nil {
			t.Fatal(err)
		}
		clk.Advance(TrialWait + time.Minute)
	}
	if contacts[out] != 0 {
		t.Fatalf("the taken-out address was contacted %d times", contacts[out])
	}
	if len(contacts) < 30 {
		t.Fatalf("only %d addresses contacted: the search did not run", len(contacts))
	}
}

// TestPlacesOutsideTheOrderNeverContacted (M1, S1): a saved state or a health
// candidate that names an address or port outside the runner's order is never
// contacted.
func TestPlacesOutsideTheOrderNeverContacted(t *testing.T) {
	addrs := addrsN(20)
	stranger := netip.MustParseAddr("10.99.0.1")
	clk := clock.NewFake(time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC))
	var bad int
	o := baseOptions(clk, func(_ context.Context, a netip.Addr, port int) ProbeOutcome {
		if a == stranger || port != 443 {
			bad++
		}
		return ProbeOutcome{Outcome: submit.OutcomeCertSeen}
	}, &obsSink{})
	o.HealthCandidates = []Endpoint{{Addr: stranger, Port: 443}, {Addr: addrs[2], Port: 8443}, {Addr: addrs[3], Port: 443}}
	r := newRunner(o, fixedSecret(), addrs, []int{443})
	if r.Contactable(stranger, 443) || r.Contactable(addrs[2], 8443) || !r.Contactable(addrs[2], 443) {
		t.Fatal("Contactable disagrees with the order")
	}
	if _, _, err := r.Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true}); err != nil {
		t.Fatal(err)
	}
	if bad != 0 {
		t.Fatalf("%d contacts outside the order", bad)
	}
}
