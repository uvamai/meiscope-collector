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

// The probe rule for second contacts: a search connects a second time to an
// address only for the health check (an address that answered, at most
// MaxPool of them) and for the trial's second look (an address that answered
// in the trial, at most once per SilenceMin). It never retries an address that
// did not answer.

// countingProbe counts the contacts per address.
func countingProbe(out string) (func(context.Context, netip.Addr, int) ProbeOutcome, map[netip.Addr]int) {
	n := map[netip.Addr]int{}
	return func(_ context.Context, a netip.Addr, _ int) ProbeOutcome {
		n[a]++
		return ProbeOutcome{Outcome: out}
	}, n
}

// TestHealthAskOnlyInPool: the health check never contacts an address outside
// the pool, i.e. one that did not answer in this search.
func TestHealthAskOnlyInPool(t *testing.T) {
	clk := clock.NewFake(t0())
	p, n := countingProbe(submit.OutcomeCertSeen)
	r := newRunner(mk(clk, p), fixedSecret(), nil, []int{443})
	h := NewHealth()
	h.Seed(addr("10.0.0.1"), 443)
	r.st, r.h = &State{}, h
	if _, err := r.probe(context.Background(), contactHealth, addr("10.0.0.2"), 443); !errors.Is(err, errRecontact) {
		t.Fatalf("health ask outside the pool: err %v, want errRecontact", err)
	}
	if _, err := r.probe(context.Background(), contactHealth, addr("10.0.0.1"), 443); err != nil {
		t.Fatalf("health ask inside the pool: %v", err)
	}
	if n[addr("10.0.0.2")] != 0 || n[addr("10.0.0.1")] != 1 {
		t.Fatalf("contacts %v, want only the pool address once", n)
	}
}

// TestHealthAskRefusedAbovePoolLimit: a pool larger than MaxPool (a damaged or
// altered position) gets no health asks at all.
func TestHealthAskRefusedAbovePoolLimit(t *testing.T) {
	clk := clock.NewFake(t0())
	p, n := countingProbe(submit.OutcomeCertSeen)
	r := newRunner(mk(clk, p), fixedSecret(), nil, []int{443})
	h := NewHealth()
	big := addrsN(MaxPool + 1)
	h.SetPool(big)
	r.st, r.h = &State{}, h
	if _, err := r.probe(context.Background(), contactHealth, big[0], 443); !errors.Is(err, errRecontact) {
		t.Fatalf("health ask with %d in the pool: err %v, want errRecontact", len(big), err)
	}
	if len(n) != 0 {
		t.Fatalf("contacts %v, want none", n)
	}
}

// TestHealthNeverAsksAFailedAddressAgain: once an address failed its second
// silence and left the pool, no later health check contacts it.
func TestHealthNeverAsksAFailedAddressAgain(t *testing.T) {
	clk := clock.NewFake(t0())
	p, n := countingProbe(submit.OutcomeTimeout)
	r := newRunner(mk(clk, p), fixedSecret(), nil, []int{443})
	h := NewHealth()
	h.Seed(addr("10.20.0.1"), 443)
	st, rep := State{}, Report{}
	for i := range 6 {
		if _, err := r.healthTick(context.Background(), h, &st, &rep, t0().Add(time.Duration(i)*40*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if got := n[addr("10.20.0.1")]; got != 2 {
		t.Fatalf("a failed address was contacted %d times, want 2 (first ask and the second silence)", got)
	}
}

// TestTrialLookRules: the trial's second look contacts only an address that
// answered in the trial, at most once per SilenceMin.
func TestTrialLookRules(t *testing.T) {
	clk := clock.NewFake(t0())
	p, n := countingProbe(submit.OutcomeCertSeen)
	r := newRunner(mk(clk, p), fixedSecret(), nil, []int{443})
	a, silent := addr("10.0.0.1"), addr("10.0.0.9")
	r.st = &State{TrialAnswered: []netip.Addr{a}}
	ctx := context.Background()
	if _, err := r.probe(ctx, contactTrialLook, silent, 443); !errors.Is(err, errRecontact) {
		t.Fatalf("look at an address that did not answer: err %v, want errRecontact", err)
	}
	if _, err := r.probe(ctx, contactTrialLook, a, 443); err != nil {
		t.Fatalf("first look: %v", err)
	}
	clk.Advance(SilenceMin - time.Second)
	if _, err := r.probe(ctx, contactTrialLook, a, 443); !errors.Is(err, errRecontact) {
		t.Fatalf("second look within SilenceMin: err %v, want errRecontact", err)
	}
	clk.Advance(time.Second)
	if _, err := r.probe(ctx, contactTrialLook, a, 443); err != nil {
		t.Fatalf("look after SilenceMin: %v", err)
	}
	if n[silent] != 0 || n[a] != 2 {
		t.Fatalf("contacts %v, want the silent address never and the answered one twice", n)
	}
}

// TestSeededPlaceNotSweptAgain: a place contacted by the seeding is not
// contacted again by the sweep, whatever its outcome; the seeding's result
// stands as the place's one result.
func TestSeededPlaceNotSweptAgain(t *testing.T) {
	clk := clock.NewFake(t0())
	addrs := addrsN(8)
	p, n := countingProbe(submit.OutcomeTimeout)
	r := newRunner(mk(clk, p), fixedSecret(), addrs, []int{443})
	seeded := map[netip.AddrPort]string{placeOf(addrs[3], 443): submit.OutcomeTimeout}
	st := State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true, Seeded: seeded}
	r.st = &st
	if _, err := r.probe(context.Background(), contactSweep, addrs[3], 443); !errors.Is(err, errRecontact) {
		t.Fatalf("sweep of a seeded place: err %v, want errRecontact", err)
	}
	if _, err := r.probe(context.Background(), contactSeed, addrs[3], 443); !errors.Is(err, errRecontact) {
		t.Fatalf("second seeding of a place: err %v, want errRecontact", err)
	}
	for range 30 {
		var err error
		st, _, err = r.Run(context.Background(), st)
		if err != nil {
			t.Fatal(err)
		}
		clk.Advance(time.Minute)
	}
	if n[addrs[3]] != 0 {
		t.Fatalf("the seeded silent place was contacted %d more times, want 0", n[addrs[3]])
	}
	for _, a := range addrs {
		if a != addrs[3] && n[a] > 1 {
			t.Fatalf("%v was contacted %d times; an address that did not answer is never retried", a, n[a])
		}
	}
}

// TestSeedingLimitedToPool: the seeding contacts at most MaxPool places.
func TestSeedingLimitedToPool(t *testing.T) {
	clk := clock.NewFake(t0())
	p, n := countingProbe(submit.OutcomeCertSeen)
	r := newRunner(mk(clk, p), fixedSecret(), nil, []int{443})
	r.st = &State{}
	many := addrsN(MaxPool + 5)
	refused := 0
	for _, a := range many {
		if _, err := r.probe(context.Background(), contactSeed, a, 443); errors.Is(err, errRecontact) {
			refused++
		}
	}
	if len(n) != MaxPool || refused != 5 {
		t.Fatalf("seeded %d, refused %d; want %d and 5", len(n), refused, MaxPool)
	}
}

// TestUnknownContactKindRefused: a contact of no known kind is refused.
func TestUnknownContactKindRefused(t *testing.T) {
	clk := clock.NewFake(t0())
	p, n := countingProbe(submit.OutcomeCertSeen)
	r := newRunner(mk(clk, p), fixedSecret(), nil, []int{443})
	r.st = &State{}
	if _, err := r.probe(context.Background(), contact(99), addr("10.0.0.1"), 443); !errors.Is(err, errRecontact) {
		t.Fatalf("err %v, want errRecontact", err)
	}
	if len(n) != 0 {
		t.Fatal("an unknown contact kind dialled")
	}
}
