package search

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/submit"

	"github.com/uvamai/meiscope-collector/internal/runner"
)

// trialSample returns the addresses the trial probes for addrs (1 % of the
// random order), so a test can drive the re-contact.
func trialSample(addrs []netip.Addr) ([]netip.Addr, int) {
	order := NewOrder(fixedSecret(), addrs).Addresses()
	n := len(order) / 100
	if n < 1 {
		n = 1
	}
	if n > len(order) {
		n = len(order)
	}
	return order[:n], n
}

// TestTrialWaitsThenRecontacts: the trial probes the 1 % sample, waits 10
// minutes, then re-contacts the addresses that answered.
func TestTrialWaitsThenRecontacts(t *testing.T) {
	addrs := addrsN(1000)
	sample, n := trialSample(addrs)
	silentAddr := sample[0]

	clk := clock.NewFake(t0())
	silent := false
	sink := &obsSink{}
	r := newRunner(baseOptions(clk, func(_ context.Context, a netip.Addr, _ int) ProbeOutcome {
		if a == silentAddr && silent {
			return ProbeOutcome{Outcome: submit.OutcomeTimeout}
		}
		return ProbeOutcome{Outcome: submit.OutcomeRefused}
	}, sink), fixedSecret(), addrs, []int{443})

	st, _, err := r.Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs})
	if err != nil {
		t.Fatal(err)
	}
	if st.TrialPassed || st.TrialWaitUntil.IsZero() {
		t.Fatalf("the trial did not wait: %+v", st)
	}
	if len(st.TrialAnswered) != n {
		t.Fatalf("trial answered %d, want %d", len(st.TrialAnswered), n)
	}

	// After the wait, the re-contact marks the first silence of a silent one.
	clk.Advance(TrialWait)
	silent = true
	st, _, err = r.Run(context.Background(), st)
	if err != nil {
		t.Fatal(err)
	}
	if st.TrialPassed {
		t.Fatalf("the trial passed before the second silence")
	}
	if _, ok := st.TrialSilent[silentAddr]; !ok {
		t.Fatalf("the first silence was not recorded: %+v", st.TrialSilent)
	}
}

// TestTrialOneSilentStops: with up to 20 answering addresses one silent one
// stops the search.
func TestTrialOneSilentStops(t *testing.T) {
	addrs := addrsN(1000)
	sample, _ := trialSample(addrs)
	silentAddr := sample[0]

	clk := clock.NewFake(t0())
	silent := false
	sink := &obsSink{}
	r := newRunner(baseOptions(clk, func(_ context.Context, a netip.Addr, _ int) ProbeOutcome {
		if a == silentAddr && silent {
			return ProbeOutcome{Outcome: submit.OutcomeTimeout}
		}
		return ProbeOutcome{Outcome: submit.OutcomeRefused}
	}, sink), fixedSecret(), addrs, []int{443})

	st, _, _ := r.Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs})
	clk.Advance(TrialWait)
	silent = true
	st, _, _ = r.Run(context.Background(), st)
	clk.Advance(40 * time.Second)
	st, rep, err := r.Run(context.Background(), st)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Stopped || !st.Stopped {
		t.Fatalf("one silent trial address did not stop: %+v", rep)
	}
}

// TestTrialManySilentSkipsBlocks: above 20 answering addresses, no more than
// one in twenty silent skips the silent blocks instead of stopping.
func TestTrialManySilentSkipsBlocks(t *testing.T) {
	// 100 addresses per /24 across 21 blocks, 1 % sample = 21 addresses (one
	// per block), so one silent is at most one in twenty.
	addrs := addrsN(2100)
	sample, n := trialSample(addrs)
	if n < 21 {
		t.Fatalf("sample is %d, want at least 21", n)
	}
	silentAddr := sample[0]

	clk := clock.NewFake(t0())
	silent := false
	sink := &obsSink{}
	r := newRunner(baseOptions(clk, func(_ context.Context, a netip.Addr, _ int) ProbeOutcome {
		if a == silentAddr && silent {
			return ProbeOutcome{Outcome: submit.OutcomeTimeout}
		}
		return ProbeOutcome{Outcome: submit.OutcomeRefused}
	}, sink), fixedSecret(), addrs, []int{443})

	st, _, _ := r.Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs})
	clk.Advance(TrialWait)
	silent = true
	st, _, _ = r.Run(context.Background(), st)
	clk.Advance(40 * time.Second)
	st, rep, err := r.Run(context.Background(), st)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Stopped || st.Stopped {
		t.Fatalf("one silent in a big trial stopped: %+v", rep)
	}
	if !st.TrialPassed {
		t.Fatalf("the trial did not pass: %+v", st)
	}
	if len(st.SkippedBlocks) != 1 {
		t.Fatalf("the silent block was not skipped: %v", st.SkippedBlocks)
	}
	if len(st.SkippedAt) != 1 {
		t.Fatalf("the skip time was not kept: %v", st.SkippedAt)
	}
}

// TestSeedHealthNoneAnswerStops: at least two candidates on different devices
// and none answering stops the search with the printed text.
func TestSeedHealthNoneAnswerStops(t *testing.T) {
	clk := clock.NewFake(t0())
	r := newRunner(Options{
		Clock: clk,
		Emit:  (&obsSink{}).emit,
		Probe: func(_ context.Context, _ netip.Addr, _ int) ProbeOutcome {
			return ProbeOutcome{Outcome: submit.OutcomeTimeout}
		},
		HealthCandidates: []Endpoint{{Addr: addr("10.20.0.1"), Port: 443}, {Addr: addr("10.20.1.1"), Port: 443}},
	}, fixedSecret(), []netip.Addr{addr("10.20.0.1"), addr("10.20.1.1")} /* candidates are in the order */, []int{443})
	h := NewHealth()
	st := State{}
	rep := Report{Outcomes: map[string]int{}}
	stop, _ := r.seedHealth(context.Background(), h, &st, &rep, t0())
	if !stop {
		t.Fatal("seed did not stop")
	}
	wantStopReason(t, st, StopNoKnownServer)
	if !st.Stopped || rep.Text != noKnownServersText {
		t.Fatalf("stop text wrong: %+v", rep)
	}
}

// TestSeedHealthFormsPool: candidates that answer form the pool; a silent one
// is not a failure.
func TestSeedHealthFormsPool(t *testing.T) {
	clk := clock.NewFake(t0())
	r := newRunner(Options{
		Clock: clk,
		Emit:  (&obsSink{}).emit,
		Probe: func(_ context.Context, a netip.Addr, _ int) ProbeOutcome {
			if a == addr("10.20.2.1") {
				return ProbeOutcome{Outcome: submit.OutcomeTimeout}
			}
			return ProbeOutcome{Outcome: submit.OutcomeCertSeen}
		},
		HealthCandidates: []Endpoint{
			{Addr: addr("10.20.0.1"), Port: 443},
			{Addr: addr("10.20.1.1"), Port: 443},
			{Addr: addr("10.20.2.1"), Port: 443},
		},
	}, fixedSecret(), []netip.Addr{addr("10.20.0.1"), addr("10.20.1.1"), addr("10.20.2.1")} /* candidates are in the order */, []int{443})
	h := NewHealth()
	st := State{}
	rep := Report{Outcomes: map[string]int{}}
	stop, _ := r.seedHealth(context.Background(), h, &st, &rep, t0())
	if stop {
		t.Fatal("seed stopped")
	}
	if len(h.Pool()) != 2 {
		t.Fatalf("pool has %d, want 2 (the silent candidate left out)", len(h.Pool()))
	}
}

// TestSeedHealthNoCandidatesText: with no candidates the search says it has no
// health check yet.
func TestSeedHealthNoCandidatesText(t *testing.T) {
	clk := clock.NewFake(t0())
	r := newRunner(Options{
		Clock: clk,
		Probe: func(_ context.Context, _ netip.Addr, _ int) ProbeOutcome {
			return ProbeOutcome{Outcome: submit.OutcomeCertSeen}
		},
	}, fixedSecret(), nil, []int{443})
	h := NewHealth()
	st := State{}
	rep := Report{}
	stop, _ := r.seedHealth(context.Background(), h, &st, &rep, t0())
	if stop {
		t.Fatal("seed stopped")
	}
	if rep.Text != noCandidatesText {
		t.Fatalf("no-candidates text missing: %q", rep.Text)
	}
}

// TestHealthTickFailsSilentAddress: a pool address silent twice 30 to 60
// seconds apart fails and its block is skipped.
func TestHealthTickFailsSilentAddress(t *testing.T) {
	clk := clock.NewFake(t0())
	r := newRunner(Options{
		Clock: clk,
		Probe: func(_ context.Context, _ netip.Addr, _ int) ProbeOutcome {
			return ProbeOutcome{Outcome: submit.OutcomeTimeout}
		},
	}, fixedSecret(), nil, []int{443})
	h := NewHealth()
	h.Seed(addr("10.20.0.1"), 443)
	st := State{}
	rep := Report{}
	now := t0()
	stop, _ := r.healthTick(context.Background(), h, &st, &rep, now)
	if stop {
		t.Fatal("the first silence stopped")
	}
	stop, _ = r.healthTick(context.Background(), h, &st, &rep, now.Add(40*time.Second))
	if stop {
		t.Fatal("one failure stopped the whole search")
	}
	if len(st.SkippedBlocks) != 1 || st.SkippedBlocks[0] != mustPrefix("10.20.0.0/24") {
		t.Fatalf("the block was not skipped: %v", st.SkippedBlocks)
	}
	if len(h.Pool()) != 0 {
		t.Fatalf("the failed address is still in the pool")
	}
}

// TestReaskPoolAfterBreak: after a break of more than an hour the pool is asked
// once; when all of two or three are silent the search stops.
func TestReaskPoolAfterBreak(t *testing.T) {
	clk := clock.NewFake(t0())
	r := newRunner(Options{
		Clock: clk,
		Probe: func(_ context.Context, _ netip.Addr, _ int) ProbeOutcome {
			return ProbeOutcome{Outcome: submit.OutcomeTimeout}
		},
	}, fixedSecret(), nil, []int{443})
	h := NewHealth()
	h.Seed(addr("10.20.0.1"), 443)
	h.Seed(addr("10.20.1.1"), 443)
	st := State{}
	rep := Report{}
	stop, _ := r.reaskPool(context.Background(), h, &st, &rep, t0())
	if !stop {
		t.Fatal("two silent pool addresses did not stop")
	}
	wantStopReason(t, st, StopHealthCheck)
	if !st.Stopped {
		t.Fatalf("not stopped: %+v", rep)
	}
}

// TestReaskPoolLeavesSilentAddresses: after a break, silent addresses leave
// the pool and are not a failure; two of three silent do not stop the search.
func TestReaskPoolLeavesSilentAddresses(t *testing.T) {
	clk := clock.NewFake(t0())
	r := newRunner(Options{
		Clock: clk,
		Probe: func(_ context.Context, a netip.Addr, _ int) ProbeOutcome {
			if a == addr("10.20.0.1") {
				return ProbeOutcome{Outcome: submit.OutcomeCertSeen}
			}
			return ProbeOutcome{Outcome: submit.OutcomeTimeout}
		},
	}, fixedSecret(), nil, []int{443})
	h := NewHealth()
	h.Seed(addr("10.20.0.1"), 443)
	h.Seed(addr("10.20.1.1"), 443)
	h.Seed(addr("10.20.2.1"), 443)
	st := State{}
	rep := Report{}
	stop, _ := r.reaskPool(context.Background(), h, &st, &rep, t0())
	if stop {
		t.Fatal("two of three silent stopped the search")
	}
	if len(h.Pool()) != 1 || h.Pool()[0] != addr("10.20.0.1") {
		t.Fatalf("the answering address did not stay in the pool: %v", h.Pool())
	}
}

// TestWindowClosesKeepsPosition: when the window is closed the search stops
// before the first attempt and keeps its position.
func TestWindowClosesKeepsPosition(t *testing.T) {
	addrs := addrsN(8)
	clk := clock.NewFake(t0()) // 08:00 UTC; the window opens at 09:00
	probed := 0
	sink := &obsSink{}
	r := newRunner(Options{
		Clock:        clk,
		MaxPerSecond: 10,
		Policy:       scope.ScanPolicy{RatePer24: 1, Burst: 1, Windows: []scope.Window{{Start: "09:00", End: "17:00"}}},
		Probe: func(_ context.Context, _ netip.Addr, _ int) ProbeOutcome {
			probed++
			return ProbeOutcome{Outcome: submit.OutcomeRefused}
		},
		Emit: sink.emit,
	}, fixedSecret(), addrs, []int{443})
	st, rep, err := r.Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true})
	if err != nil {
		t.Fatal(err)
	}
	if probed != 0 {
		t.Fatalf("probed %d while the window was closed", probed)
	}
	if st.Step != 0 || rep.NotRun != 8 {
		t.Fatalf("step %d, not_run %d, want step 0, not_run 8", st.Step, rep.NotRun)
	}
}

// TestThreeStartsWithoutProgressStop: three starts that make no persisted
// progress stop the search until a person continues it. Each run's progress is
// lost (a crash), but the pre-connection save keeps the count on disk.
func TestThreeStartsWithoutProgressStop(t *testing.T) {
	addrs := addrsN(8)
	clk := clock.NewFake(t0())
	path := filepath.Join(t.TempDir(), "search.json")
	st := State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true}
	for range 3 {
		r := newRunner(Options{
			Clock:        clk,
			MaxPerSecond: 10,
			Policy:       scope.ScanPolicy{RatePer24: 1, Burst: 1},
			Probe: func(_ context.Context, _ netip.Addr, _ int) ProbeOutcome {
				return ProbeOutcome{Outcome: submit.OutcomeRefused}
			},
			Emit: (&obsSink{}).emit,
			Save: func(s State) error { return s.Save(path) },
		}, fixedSecret(), addrs, []int{443})
		_, _, _ = r.Run(context.Background(), st)
		// The process crashes here: only the pre-connection save reached disk.
		loaded, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		st = loaded
	}
	if st.StartsWithoutProgress < 3 {
		t.Fatalf("three starts without persisted progress: count %d on disk", st.StartsWithoutProgress)
	}
	wantStopReason(t, st, StopRepeatedRestarts)
	if !st.Stopped {
		t.Fatalf("three starts without persisted progress did not stop")
	}
}

// TestFirstConnectionDelayed: the first connection comes at least 2 seconds
// after the start.
func TestFirstConnectionDelayed(t *testing.T) {
	addrs := addrsN(1)
	clk := clock.NewFake(t0())
	firstAt := time.Time{}
	sink := &obsSink{}
	r := newRunner(baseOptions(clk, func(_ context.Context, _ netip.Addr, _ int) ProbeOutcome {
		if firstAt.IsZero() {
			firstAt = clk.Now()
		}
		return ProbeOutcome{Outcome: submit.OutcomeRefused}
	}, sink), fixedSecret(), addrs, []int{443})
	if _, _, err := r.Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true}); err != nil {
		t.Fatal(err)
	}
	if d := firstAt.Sub(t0()); d < StartDelay {
		t.Fatalf("first connection %v after the start, want at least %v", d, StartDelay)
	}
}

// TestSkippedBlockNotProbed: an address in a skipped block is never probed.
func TestSkippedBlockNotProbed(t *testing.T) {
	addrs := addrsN(8)
	clk := clock.NewFake(t0())
	sink := &obsSink{}
	var probed []netip.Addr
	r := newRunner(baseOptions(clk, func(_ context.Context, a netip.Addr, _ int) ProbeOutcome {
		probed = append(probed, a)
		return ProbeOutcome{Outcome: submit.OutcomeRefused}
	}, sink), fixedSecret(), addrs, []int{443})
	st := State{
		Secret: fixedSecret(), Addresses: addrs, TrialPassed: true,
		SkippedBlocks: []netip.Prefix{mustPrefix("10.0.0.0/24")},
	}
	if _, _, err := r.Run(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(probed, addrs[0]) {
		t.Fatalf("a skipped block was probed: %v", probed)
	}
	if len(probed) != 7 {
		t.Fatalf("probed %d, want 7", len(probed))
	}
}

// TestContinueKeepsSkippedBlocks: continue clears the stop and the recent
// skips but keeps the skipped blocks until the next search.
func TestContinueKeepsSkippedBlocks(t *testing.T) {
	s := State{
		Stopped:               true,
		StartsWithoutProgress: 3,
		SkippedBlocks:         []netip.Prefix{mustPrefix("10.20.0.0/24")},
		SkippedAt:             map[netip.Prefix]time.Time{mustPrefix("10.20.0.0/24"): t0()},
	}
	Continue(&s)
	if s.Stopped || s.StartsWithoutProgress != 0 {
		t.Fatalf("continue did not clear the stop: %+v", s)
	}
	if len(s.SkippedAt) != 0 {
		t.Fatalf("continue kept the recent skips: %+v", s.SkippedAt)
	}
	if len(s.SkippedBlocks) != 1 {
		t.Fatalf("continue lost the skipped blocks: %+v", s.SkippedBlocks)
	}
}

// TestPauseMidSeedEndsThePieceWithoutADecision: a pause that begins while the
// seeding runs ends the piece with the pacing error; it is not counted as a
// silence and the search is not stopped (the round-2 R2-3 rule at the seed
// place itself).
func TestPauseMidSeedEndsThePieceWithoutADecision(t *testing.T) {
	clk := clock.NewFake(t0())
	calls := 0
	paused := false
	r := newRunner(Options{
		Clock:  clk,
		Emit:   (&obsSink{}).emit,
		Pacing: runner.NewSharedPacer(clk),
		Paused: func() bool { return paused },
		Probe: func(_ context.Context, _ netip.Addr, _ int) ProbeOutcome {
			calls++
			paused = true // the pause begins after the first contact
			return ProbeOutcome{Outcome: submit.OutcomeTimeout}
		},
		HealthCandidates: []Endpoint{{Addr: addr("10.20.0.1"), Port: 443}, {Addr: addr("10.20.1.1"), Port: 443}},
	}, fixedSecret(), []netip.Addr{addr("10.20.0.1"), addr("10.20.1.1")} /* candidates are in the order */, []int{443})
	h := NewHealth()
	st := State{}
	rep := Report{Outcomes: map[string]int{}}
	stop, err := r.seedHealth(context.Background(), h, &st, &rep, t0())
	if !errors.Is(err, runner.ErrPaused) {
		t.Fatalf("the pacing error was swallowed: stop=%v err=%v", stop, err)
	}
	if calls != 1 {
		t.Fatalf("contacts during the pause: %d", calls)
	}
	if st.Stopped || rep.Stopped || rep.Text != "" {
		t.Fatalf("a pause decided the search: %+v", rep)
	}
}
