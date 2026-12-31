package search

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/runner"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// silentGaps runs a search over six silent addresses of one /24 and returns
// the time between consecutive contacts.
func silentGaps(t *testing.T, cands []Endpoint) []time.Duration {
	t.Helper()
	var addrs []netip.Addr
	for i := range 6 {
		addrs = append(addrs, netip.AddrFrom4([4]byte{10, 7, 7, byte(10 + i)}))
	}
	clk := clock.NewFake(time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC))
	var at []time.Time
	o := baseOptions(clk, func(_ context.Context, _ netip.Addr, _ int) ProbeOutcome {
		at = append(at, clk.Now())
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

// TestSilenceBacksOffWithoutHealthCheck (S1): a search with no health-check
// candidates backs off on silence in a network like an ordinary scan, each
// timeout in a row doubling the interval; with candidates the health check
// guards it and the pace stays at the order's rate.
func TestSilenceBacksOffWithoutHealthCheck(t *testing.T) {
	gaps := silentGaps(t, nil)
	for i := 1; i < len(gaps); i++ {
		if gaps[i] < 2*gaps[i-1]-time.Millisecond {
			t.Fatalf("without a health check the gaps %v do not double on silence", gaps)
		}
	}
	if gaps[len(gaps)-1] < 16*time.Second {
		t.Fatalf("gaps %v: no back-off on silence", gaps)
	}
	outside := []Endpoint{{Addr: netip.MustParseAddr("10.9.9.9"), Port: 443}}
	for _, g := range silentGaps(t, outside) {
		if g > 1100*time.Millisecond {
			t.Fatalf("with a health check the gap %v grew; want the order's rate", g)
		}
	}
}
