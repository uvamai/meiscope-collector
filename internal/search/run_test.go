package search

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// obsSink collects emitted observations.
type obsSink struct {
	mu  sync.Mutex
	obs []submit.Observation
}

func (s *obsSink) emit(o submit.Observation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.obs = append(s.obs, o)
	return nil
}

// addrsN returns n addresses, each in its own /24.
func addrsN(n int) []netip.Addr {
	out := make([]netip.Addr, n)
	for i := range n {
		out[i] = netip.AddrFrom4([4]byte{10, byte(i), 0, 1})
	}
	return out
}

func baseOptions(clk clock.Clock, probe func(context.Context, netip.Addr, int) ProbeOutcome, sink *obsSink) Options {
	return Options{
		Clock:        clk,
		MaxPerSecond: 10,
		Policy:       scope.ScanPolicy{RatePer24: 1, Burst: 1, ConnectTimeoutSeconds: 5},
		Probe:        probe,
		Emit:         sink.emit,
	}
}

// TestRunFollowsOrder: the search probes every address in the random order,
// port by port.
func TestRunFollowsOrder(t *testing.T) {
	addrs := addrsN(16)
	want := NewOrder(fixedSecret(), addrs).Addresses()
	var got []netip.Addr
	clk := clock.NewFake(time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC))
	sink := &obsSink{}
	r := newRunner(baseOptions(clk, func(_ context.Context, a netip.Addr, _ int) ProbeOutcome {
		got = append(got, a)
		return ProbeOutcome{Outcome: submit.OutcomeRefused}
	}, sink), fixedSecret(), addrs, []int{443})
	_, rep, err := r.Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("probed order differs from the random order")
	}
	if rep.Attempts != 16 || rep.Outcomes[submit.OutcomeRefused] != 16 {
		t.Fatalf("report %+v", rep)
	}
}

// TestRunPortByPort: every port uses the same order, and one port is finished
// before the next begins.
func TestRunPortByPort(t *testing.T) {
	addrs := addrsN(8)
	want := NewOrder(fixedSecret(), addrs).Addresses()
	var got []attempt
	clk := clock.NewFake(time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC))
	sink := &obsSink{}
	r := newRunner(baseOptions(clk, func(_ context.Context, a netip.Addr, port int) ProbeOutcome {
		got = append(got, attempt{port: port, addr: a})
		return ProbeOutcome{Outcome: submit.OutcomeTimeout}
	}, sink), fixedSecret(), addrs, []int{443, 636})
	if _, _, err := r.Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true}); err != nil {
		t.Fatal(err)
	}
	for i, a := range want {
		if got[i].port != 443 || got[i].addr != a {
			t.Fatalf("port 443 place %d: %v", i, got[i])
		}
	}
	for i, a := range want {
		j := len(want) + i
		if got[j].port != 636 || got[j].addr != a {
			t.Fatalf("port 636 place %d: %v", i, got[j])
		}
	}
}

// TestRunOwnErrorsStop: 20 own-side errors in a row stop the search until a
// person continues it.
func TestRunOwnErrorsStop(t *testing.T) {
	addrs := addrsN(64)
	clk := clock.NewFake(time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC))
	sink := &obsSink{}
	r := newRunner(baseOptions(clk, func(_ context.Context, _ netip.Addr, _ int) ProbeOutcome {
		return ProbeOutcome{OwnError: true}
	}, sink), fixedSecret(), addrs, []int{443})
	state, rep, err := r.Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true})
	if err != nil {
		t.Fatal(err)
	}
	wantStopReason(t, state, StopCannotReachNetwork)
	if !rep.Stopped || !state.Stopped {
		t.Fatalf("20 own-side errors did not stop the search: %+v", rep)
	}
	if rep.OwnErrors != OwnErrorLimit {
		t.Fatalf("own errors %d, want %d", rep.OwnErrors, OwnErrorLimit)
	}
	if rep.Attempts != 0 {
		t.Fatalf("own-side errors must not be attempts: %+v", rep)
	}
}

// TestRunTrialOwnErrorsStop: twenty own-side errors in a row stop the trial.
// The trial is large enough that the half rule does not fire first.
func TestRunTrialOwnErrorsStop(t *testing.T) {
	addrs := addrsN(5000) // trial = ceil(5000/100) = 50
	clk := clock.NewFake(time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC))
	sink := &obsSink{}
	n := 0
	r := newRunner(baseOptions(clk, func(_ context.Context, _ netip.Addr, _ int) ProbeOutcome {
		n++
		return ProbeOutcome{OwnError: true}
	}, sink), fixedSecret(), addrs, []int{443})
	state, rep, err := r.Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs})
	if err != nil {
		t.Fatal(err)
	}
	wantStopReason(t, state, StopCannotReachNetwork)
	if !rep.Stopped || !state.Stopped {
		t.Fatalf("twenty own-side errors in a row did not stop the trial: %+v", rep)
	}
	if n != OwnErrorLimit {
		t.Fatalf("own errors %d, want %d", n, OwnErrorLimit)
	}
}

// TestRunExpiry: when the order's own end time passes, the search stops at
// once with the expired outcome.
func TestRunExpiry(t *testing.T) {
	addrs := addrsN(8)
	clk := clock.NewFake(time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC))
	sink := &obsSink{}
	r := newRunner(Options{
		Clock:        clk,
		MaxPerSecond: 10,
		Policy:       scope.ScanPolicy{RatePer24: 1, Burst: 1},
		Probe: func(_ context.Context, _ netip.Addr, _ int) ProbeOutcome {
			return ProbeOutcome{Outcome: submit.OutcomeRefused}
		},
		Emit:     sink.emit,
		NotAfter: clk.Now().Add(time.Hour), // not yet
	}, fixedSecret(), addrs, []int{443})
	// Advance the clock past the order's end before the run.
	clk.Advance(2 * time.Hour)
	state, rep, err := r.Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Expired {
		t.Fatalf("the run past the order's end was not marked expired: %+v", rep)
	}
	if state.Step != 0 || rep.Attempts != 0 {
		t.Fatalf("an expired search made attempts: %+v", rep)
	}
}

// TestRunSkip: an address or port taken out is skipped at once, in the same
// order, and never probed.
func TestRunSkip(t *testing.T) {
	addrs := addrsN(8)
	clk := clock.NewFake(time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC))
	sink := &obsSink{}
	skip := addrs[0]
	var probed []netip.Addr
	r := newRunner(Options{
		Clock:        clk,
		MaxPerSecond: 10,
		Policy:       scope.ScanPolicy{RatePer24: 1, Burst: 1},
		Probe: func(_ context.Context, a netip.Addr, _ int) ProbeOutcome {
			probed = append(probed, a)
			return ProbeOutcome{Outcome: submit.OutcomeRefused}
		},
		Emit:      sink.emit,
		SkipAddrs: map[netip.Addr]bool{skip: true},
	}, fixedSecret(), addrs, []int{443})
	_, _, err := r.Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true})
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(probed, skip) {
		t.Fatalf("a taken-out address was probed")
	}
	if len(probed) != len(addrs)-1 {
		t.Fatalf("probed %d, want %d", len(probed), len(addrs)-1)
	}
}

// TestRunLogTotalsOnly: the search's log holds totals only, never an address,
// the secret or the position.
func TestRunLogTotalsOnly(t *testing.T) {
	addrs := addrsN(8)
	clk := clock.NewFake(time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC))
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	sink := &obsSink{}
	r := newRunner(Options{
		Clock:        clk,
		MaxPerSecond: 10,
		Policy:       scope.ScanPolicy{RatePer24: 1, Burst: 1},
		Probe: func(_ context.Context, _ netip.Addr, _ int) ProbeOutcome {
			return ProbeOutcome{Outcome: submit.OutcomeRefused}
		},
		Emit:   sink.emit,
		Logger: log,
	}, fixedSecret(), addrs, []int{443})
	if _, _, err := r.Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, a := range addrs {
		if strings.Contains(out, a.String()) {
			t.Fatalf("log leaks an address: %q", out)
		}
	}
	if strings.Contains(out, "secret") || strings.Contains(out, "step") {
		t.Fatalf("log leaks the secret or position: %q", out)
	}
	if !strings.Contains(out, "attempts=8") {
		t.Fatalf("log does not hold the totals: %q", out)
	}
}

// TestContinueClearsStop: Continue clears the stopped flag so a person can
// resume the search without repeating the check that stopped it.
func TestContinueClearsStop(t *testing.T) {
	s := State{Stopped: true, StartsWithoutProgress: 3}
	Continue(&s)
	if s.Stopped || s.StartsWithoutProgress != 0 {
		t.Fatalf("Continue did not clear the stop: %+v", s)
	}
}

// TestRunJudgesBlocksAtTheFinish: a search that runs to its end judges its
// blocks once, at the finish, from the certificates it saw; every block is
// too small the first time (no baseline yet) and takes its certificate-givers
// as the baseline.
func TestRunJudgesBlocksAtTheFinish(t *testing.T) {
	addrs := addrsN(4)
	clk := clock.NewFake(time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC))
	sink := &obsSink{}
	r := newRunner(baseOptions(clk, func(context.Context, netip.Addr, int) ProbeOutcome {
		return ProbeOutcome{Outcome: submit.OutcomeCertSeen}
	}, sink), fixedSecret(), addrs, []int{443})
	st, _, err := r.Run(context.Background(), State{
		Secret: fixedSecret(), Addresses: addrs, TrialPassed: true,
		Ranges: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/14")}, Ports: []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	if st.Secret != [32]byte{} {
		t.Fatalf("the search did not finish")
	}
	if st.Blocks == nil || st.Blocks.TooSmall != 4 || st.Blocks.MostlySilent != 0 {
		t.Fatalf("blocks %+v, want 4 too small", st.Blocks)
	}
	if len(st.Baselines) != 4 {
		t.Fatalf("baselines %v, want one per block", st.Baselines)
	}
}
