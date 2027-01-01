package search

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/runner"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// silentGaps runs a search over six silent addresses of one /24 and returns
// the time between consecutive contacts.
func silentGaps(t *testing.T, cands []Endpoint, answering ...netip.Addr) []time.Duration {
	t.Helper()
	var addrs []netip.Addr
	for i := range 6 {
		addrs = append(addrs, netip.AddrFrom4([4]byte{10, 7, 7, byte(10 + i)}))
	}
	clk := clock.NewFake(time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC))
	var at []time.Time
	o := baseOptions(clk, func(_ context.Context, a netip.Addr, _ int) ProbeOutcome {
		at = append(at, clk.Now())
		if slices.Contains(answering, a) {
			return ProbeOutcome{Outcome: submit.OutcomeCertSeen}
		}
		return ProbeOutcome{Outcome: submit.OutcomeTimeout}
	}, &obsSink{})
	o.Pacing = runner.NewSharedPacer(clk)
	o.HealthCandidates = cands
	start := State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true}
	if _, _, err := newRunner(o, fixedSecret(), addrs, []int{443}).Run(context.Background(), start); err != nil {
		t.Fatal(err)
	}
	if len(at) != len(addrs) {
		t.Fatalf("%d contacts, want %d", len(at), len(addrs))
	}
	var gaps []time.Duration
	for i := 1; i < len(at); i++ {
		gaps = append(gaps, at[i].Sub(at[i-1]))
	}
	return gaps
}

// TestSilenceBacksOffWithoutHealthCheck: a search whose health check has no
// address to ask backs off on silence in a network like an ordinary scan, each
// timeout in a row doubling the interval: with no candidates, and with
// candidates that lie outside the order (S-R1), so the pool stays empty. With
// an answering address in the pool the health check guards the search and the
// pace stays at the order's rate.
func TestSilenceBacksOffWithoutHealthCheck(t *testing.T) {
	outside := []Endpoint{{Addr: netip.MustParseAddr("10.9.9.9"), Port: 443}}
	for name, cands := range map[string][]Endpoint{"no candidates": nil, "candidates outside the order": outside} {
		gaps := silentGaps(t, cands)
		for i := 1; i < len(gaps); i++ {
			if gaps[i] < 2*gaps[i-1]-time.Millisecond {
				t.Fatalf("%s: the gaps %v do not double on silence", name, gaps)
			}
		}
		if gaps[len(gaps)-1] < 16*time.Second {
			t.Fatalf("%s: gaps %v: no back-off on silence", name, gaps)
		}
	}
	server := netip.AddrFrom4([4]byte{10, 7, 7, 10})
	for _, g := range silentGaps(t, []Endpoint{{Addr: server, Port: 443}}, server) {
		if g > 1100*time.Millisecond {
			t.Fatalf("with a health check the gap %v grew; want the order's rate", g)
		}
	}
}
