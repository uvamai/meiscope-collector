package search

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/runner"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// mk builds the options of a search run with the shared pacer, so the tests
// exercise the real pacing, not only single functions.
func mk(clk clock.Clock, p func(context.Context, netip.Addr, int) ProbeOutcome) Options {
	o := baseOptions(clk, p, &obsSink{})
	o.Pacing = runner.NewSharedPacer(clk)
	return o
}

// A: a caller that calls Run once a minute, every device healthy.
func TestTrialEveryMinute(t *testing.T) {
	addrs := addrsN(200)
	clk := clock.NewFake(t0())
	r := newRunner(mk(clk, alwaysCert), fixedSecret(), addrs, []int{443})
	st := State{Secret: fixedSecret(), Addresses: addrs}
	for i := range 20 {
		var rep Report
		st, rep, _ = r.Run(context.Background(), st)
		if rep.Stopped {
			t.Fatalf("healthy network: stopped at call %d, text %q, trial passed %v", i+1, rep.Text, st.TrialPassed)
		}
		clk.Advance(time.Minute)
	}
}

// B: trial address silent, Run called each 65 s after the wait.
func TestTrialSilentNeverDecides(t *testing.T) {
	addrs := addrsN(200)
	clk := clock.NewFake(t0())
	dead, asks := false, 0
	r := newRunner(mk(clk, func(context.Context, netip.Addr, int) ProbeOutcome {
		if dead {
			asks++
			return ProbeOutcome{Outcome: submit.OutcomeTimeout}
		}
		return ProbeOutcome{Outcome: submit.OutcomeCertSeen}
	}), fixedSecret(), addrs, []int{443})
	st, _, _ := r.Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs})
	clk.Advance(TrialWait)
	dead = true
	for range 30 {
		st, _, _ = r.Run(context.Background(), st)
		if st.Stopped {
			return
		}
		clk.Advance(63 * time.Second)
	}
	t.Fatalf("silent trial devices: 30 runs, %d contacts, neither stopped nor passed (passed=%v)", asks, st.TrialPassed)
}

// C: continue after a failed trial.
func TestContinueAfterTrialStop(t *testing.T) {
	addrs := addrsN(200)
	clk := clock.NewFake(t0())
	r := newRunner(mk(clk, alwaysCert), fixedSecret(), addrs, []int{443})
	st := State{Secret: fixedSecret(), Addresses: addrs, HealthLastCheck: t0(), TrialWaitUntil: t0().Add(-time.Minute), TrialAnsweredTotal: 2, TrialFailed: addrs[:1], Stopped: true}
	Continue(&st)
	st, rep, _ := r.Run(context.Background(), st)
	if st.Stopped {
		t.Fatalf("after Continue the search stops again at once: attempts %d", rep.Attempts)
	}
}

// D: servers die during a real run, one block each (a gateway fails).
func TestGatewayDies(t *testing.T) {
	for _, pool := range []int{1, 4, 12} {
		addrs := addrsN(250)
		clk := clock.NewFake(t0())
		dieAt := t0().Add(200 * time.Second)
		o := mk(clk, func(_ context.Context, _ netip.Addr, _ int) ProbeOutcome {
			if clk.Now().After(dieAt) {
				_ = clk.Sleep(context.Background(), 5*time.Second)
				return ProbeOutcome{Outcome: submit.OutcomeTimeout}
			}
			return ProbeOutcome{Outcome: submit.OutcomeCertSeen}
		})
		o.Policy.RatePer24 = 1
		for i := range pool {
			o.HealthCandidates = append(o.HealthCandidates, Endpoint{Addr: netip.AddrFrom4([4]byte{172, 16, byte(i), 1}), Port: 443})
		}
		var seq []netip.Addr
		for i := range 250 {
			for j := range 8 {
				seq = append(seq, netip.AddrFrom4([4]byte{10, byte(i), 0, byte(j + 1)}))
			}
		}
		_ = addrs
		o.MaxPerSecond = 1
		r := newRunner(o, fixedSecret(), seq, []int{443})
		st := State{Secret: fixedSecret(), Addresses: seq, TrialPassed: true}
		st, rep, err := r.Run(context.Background(), st)
		t.Logf("pool %d: ran %v, attempts %d, outcomes %v, stopped %v, skipped blocks %d, err %v", pool, clk.Now().Sub(t0()), rep.Attempts, rep.Outcomes, st.Stopped, len(st.SkippedBlocks), err)
		if pool >= 4 && !st.Stopped {
			t.Errorf("pool %d: everything has been silent for %v and the search did not stop", pool, clk.Now().Sub(dieAt))
		}
	}
}

// E: the all-of-two rule driven through healthTick at 40 s.
func TestAllOfTwoFail(t *testing.T) {
	clk := clock.NewFake(t0())
	r := newRunner(mk(clk, alwaysTimeout), fixedSecret(), nil, []int{443})
	h := NewHealth()
	h.Seed(addr("10.20.0.1"), 443)
	h.Seed(addr("10.20.1.1"), 443)
	st, rep := State{}, Report{}
	_, _ = r.healthTick(context.Background(), h, &st, &rep, t0())
	stop, err := r.healthTick(context.Background(), h, &st, &rep, t0().Add(40*time.Second))
	if err != nil {
		t.Fatalf("health check: %v", err)
	}
	if !stop {
		t.Fatalf("both of two pool addresses failed (skipped %d, pool %d) and the search goes on", len(st.SkippedBlocks), len(h.Pool()))
	}
}

// F: restart after a break: the pool is asked on which port?
func TestPoolAfterRestart(t *testing.T) {
	addrs := addrsN(100)
	clk := clock.NewFake(t0())
	var ports []int
	r := newRunner(mk(clk, func(_ context.Context, _ netip.Addr, p int) ProbeOutcome {
		ports = append(ports, p)
		return ProbeOutcome{Outcome: submit.OutcomeCertSeen}
	}), fixedSecret(), addrs, []int{443})
	p := filepath.Join(t.TempDir(), "search.json")
	st := State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true, Pool: addrs[:4], HealthLastCheck: t0().Add(-2 * time.Hour)}
	if err := st.Save(p); err != nil {
		t.Fatal(err)
	}
	st, _ = Load(p)
	st, _, _ = r.Run(context.Background(), st)
	if st.Stopped {
		t.Fatalf("healthy network, break of 2 h: stopped; ports asked %v", ports)
	}
}

// G: window closed, with candidates.
func TestSeedWhileWindowClosed(t *testing.T) {
	addrs := addrsN(8)
	clk := clock.NewFake(t0())
	n := 0
	o := mk(clk, func(context.Context, netip.Addr, int) ProbeOutcome {
		n++
		return ProbeOutcome{Outcome: submit.OutcomeCertSeen}
	})
	o.Policy.Windows = []scope.Window{{Start: "09:00", End: "17:00"}}
	o.HealthCandidates = []Endpoint{{Addr: addrs[0], Port: 443}, {Addr: addrs[1], Port: 443}}
	st, rep, _ := newRunner(o, fixedSecret(), addrs, []int{443}).Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs})
	if st.Stopped {
		t.Fatalf("closed window: stopped with %q after %d contacts", rep.Text, n)
	}
}

func TestExpiredContacts(t *testing.T) {
	addrs := addrsN(8)
	clk := clock.NewFake(t0())
	n := 0
	o := mk(clk, func(context.Context, netip.Addr, int) ProbeOutcome {
		n++
		return ProbeOutcome{Outcome: submit.OutcomeCertSeen}
	})
	o.NotAfter = t0().Add(-time.Hour)
	o.HealthCandidates = []Endpoint{{Addr: addrs[0], Port: 443}, {Addr: addrs[1], Port: 443}}
	_, rep, _ := newRunner(o, fixedSecret(), addrs, []int{443}).Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs})
	if n > 0 || !rep.Expired {
		t.Fatalf("order ended an hour ago: %d contacts, expired=%v", n, rep.Expired)
	}
}

// H: taken-out address in the pool and in the trial.
func TestExcludedStillContacted(t *testing.T) {
	addrs := addrsN(8)
	clk := clock.NewFake(t0())
	hit := 0
	o := mk(clk, func(_ context.Context, a netip.Addr, _ int) ProbeOutcome {
		if a == addrs[0] {
			hit++
		}
		return ProbeOutcome{Outcome: submit.OutcomeCertSeen}
	})
	o.SkipAddrs = map[netip.Addr]bool{addrs[0]: true}
	o.HealthCandidates = []Endpoint{{Addr: addrs[0], Port: 443}, {Addr: addrs[1], Port: 443}}
	st := State{Secret: fixedSecret(), Addresses: addrs, HealthLastCheck: t0(), TrialAnswered: addrs[:2], TrialAnsweredTotal: 2, TrialWaitUntil: t0().Add(-time.Second), TrialSilent: map[netip.Addr]time.Time{}}
	_, _, _ = newRunner(o, fixedSecret(), addrs, []int{443}).Run(context.Background(), st)
	trial := hit
	hit = 0
	_, _, _ = newRunner(o, fixedSecret(), addrs, []int{443}).Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true})
	if trial+hit > 0 {
		t.Fatalf("an address taken out was contacted: re-contact %d, health check %d", trial, hit)
	}
}

// I: stopped state.
func TestStoppedStateRuns(t *testing.T) {
	addrs := addrsN(8)
	n := 0
	clk := clock.NewFake(t0())
	st := State{Ranges: []netip.Prefix{mustPrefix("10.0.0.0/8")}, Ports: []int{443}, Secret: fixedSecret(), Addresses: addrs, TrialPassed: true, Stopped: true}
	st, err := Start(st, nil, st.Ranges, st.Ports, addrs, t0(), "")
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = newRunner(mk(clk, func(context.Context, netip.Addr, int) ProbeOutcome {
		n++
		return ProbeOutcome{Outcome: submit.OutcomeRefused}
	}), fixedSecret(), addrs, []int{443}).Run(context.Background(), st)
	if n > 0 {
		t.Fatalf("a stopped search made %d contacts, err %v", n, err)
	}
}

// J: end of a search, then the next.
func TestEndOfSearch(t *testing.T) {
	addrs := addrsN(8)
	clk := clock.NewFake(t0())
	rg, ports := []netip.Prefix{mustPrefix("10.0.0.0/8")}, []int{443}
	st := State{Ranges: rg, Ports: ports, Secret: fixedSecret(), Addresses: addrs, TrialPassed: true, LastStart: t0()}
	st, rep, _ := newRunner(mk(clk, alwaysCert), fixedSecret(), addrs, ports).Run(context.Background(), st)
	if rep.Attempts != 8 {
		t.Fatal(rep)
	}
	if st.Secret != [32]byte{} {
		t.Errorf("search finished, the secret is still there")
	}
	next, err := Start(st, nil, rg, ports, addrs, t0().Add(7*24*time.Hour), "")
	if next.Step != 0 || next.TrialPassed || err != nil {
		t.Errorf("a week later, same job: step %d of 8, trial passed %v, err %v (no new search)", next.Step, next.TrialPassed, err)
	}
	_, err = Start(st, nil, []netip.Prefix{mustPrefix("10.0.0.0/8"), mustPrefix("172.16.0.0/24")}, ports, addrs, t0().Add(7*24*time.Hour), "")
	if err != nil {
		t.Errorf("a week later, one range added: %v", err)
	}
	st.Secret = [32]byte{}
	st.Baselines = map[netip.Prefix][]netip.Addr{mustPrefix("10.20.0.0/24"): addrs[:1]}
	n2, _ := Start(st, nil, []netip.Prefix{mustPrefix("10.0.0.0/8"), mustPrefix("172.16.0.0/24")}, ports, addrs, t0().Add(7*24*time.Hour), "")
	if len(n2.Baselines) == 0 || len(n2.Endpoints) == 0 {
		t.Errorf("secret removed by hand, one range added: baselines %d, endpoints %d of 8 kept", len(n2.Baselines), len(n2.Endpoints))
	}
}

// K: shorter blocks padded before sorting.
func TestPadding(t *testing.T) {
	addrs := Addresses([]netip.Prefix{mustPrefix("10.20.0.0/24"), mustPrefix("10.20.1.0/28")}, nil)
	got := NewOrder(fixedSecret(), addrs).Addresses()
	last := 0
	for i, a := range got {
		if NetworkOf(a) == mustPrefix("10.20.1.0/24") {
			last = i + 1
		}
	}
	if last < len(got)/2 {
		t.Fatalf("all 16 addresses of the short block come in the first %d of %d places: everything later is from the long block", last, len(got))
	}
}

// L: errors with content.
func TestLoadErrorContent(t *testing.T) {
	p := filepath.Join(t.TempDir(), "search.json")
	for _, c := range []string{`{"pool":["10.20.7.14x"]}`, `{"baselines":{"10.20.7.0/24":["10.20.7.14"],"10.20.8.0/24":5}}`, `{"last_start":"10.20.7.14"}`} {
		_ = os.WriteFile(p, []byte(c), 0o600)
		_, err := Load(p)
		if err != nil && strings.Contains(err.Error(), "10.20.") {
			t.Errorf("%v", err)
		}
	}
}

// M: own errors are not silence.
func TestOwnErrorIsNotSilence(t *testing.T) {
	clk := clock.NewFake(t0())
	r := newRunner(mk(clk, func(context.Context, netip.Addr, int) ProbeOutcome { return ProbeOutcome{OwnError: true} }), fixedSecret(), nil, []int{443})
	h := NewHealth()
	h.Seed(addr("10.20.0.1"), 443)
	st, rep := State{}, Report{}
	_, _ = r.healthTick(context.Background(), h, &st, &rep, t0())
	_, _ = r.healthTick(context.Background(), h, &st, &rep, t0().Add(40*time.Second))
	if len(st.SkippedBlocks) > 0 {
		t.Fatalf("two errors of the collector itself failed a server: skipped %v, own errors counted %d", st.SkippedBlocks, rep.OwnErrors)
	}
}

// N: long trial at a low rate; 20 own errors in a row inside the trial.
func TestLongTrial(t *testing.T) {
	var addrs []netip.Addr
	for i := range 256 {
		for j := 1; j < 255; j++ {
			addrs = append(addrs, netip.AddrFrom4([4]byte{10, 0, byte(i), byte(j)}))
		}
	}
	clk := clock.NewFake(t0())
	seen := map[netip.Addr]int{}
	o := mk(clk, func(_ context.Context, a netip.Addr, _ int) ProbeOutcome {
		seen[a]++
		return ProbeOutcome{Outcome: submit.OutcomeRefused}
	})
	o.MaxPerSecond = 1
	r := newRunner(o, fixedSecret(), addrs, []int{443, 636})
	st := State{Secret: fixedSecret(), Addresses: addrs}
	for range 5 {
		st, _, _ = r.Run(context.Background(), st)
	}
	most := 0
	for _, n := range seen {
		most = max(most, n)
	}
	if st.TrialWaitUntil.IsZero() {
		t.Errorf("/16, 2 ports, 1 per second: after 5 pieces the trial of 1301 has not ended; %d different addresses, one of them contacted %d times", len(seen), most)
	}
	n := 0
	o = mk(clk, func(context.Context, netip.Addr, int) ProbeOutcome { n++; return ProbeOutcome{OwnError: true} })
	_, _, _ = newRunner(o, fixedSecret(), addrs, []int{443, 636}).Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs})
	if n > 20 {
		t.Errorf("own errors in the trial: %d in a row before the stop, want 20", n)
	}
}

// O: two endpoints of one device.
func TestOneDeviceTwoPorts(t *testing.T) {
	clk := clock.NewFake(t0())
	o := mk(clk, alwaysTimeout)
	o.HealthCandidates = []Endpoint{{Addr: addr("10.0.0.1"), Port: 443}, {Addr: addr("10.0.0.1"), Port: 636}}
	st, rep, _ := newRunner(o, fixedSecret(), addrsN(8), []int{443}).Run(context.Background(), State{})
	if st.Stopped {
		t.Fatalf("one silent device with two ports: %q", rep.Text)
	}
}

// alwaysCert and alwaysTimeout are the probe helpers the tests use.
func alwaysCert(context.Context, netip.Addr, int) ProbeOutcome {
	return ProbeOutcome{Outcome: submit.OutcomeCertSeen}
}

func alwaysTimeout(context.Context, netip.Addr, int) ProbeOutcome {
	return ProbeOutcome{Outcome: submit.OutcomeTimeout}
}
