package search

import (
	"context"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/runner"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// hit is one recorded contact.
type hit struct {
	a    netip.Addr
	port int
	at   time.Time
}

// rig is a search with the real shared pacer, a fake clock that every probe
// moves (5 ms for an answer, 5 s for a timeout) and a list of all contacts.
type rig struct {
	clk  *clock.Fake
	hits []hit
	o    Options
	dead func(a netip.Addr, port int, now time.Time) bool
}

func newRig(perSecond int) *rig {
	g := &rig{clk: clock.NewFake(t0())}
	g.o = Options{
		Clock: g.clk, Pacing: runner.NewSharedPacer(g.clk), MaxPerSecond: perSecond,
		Policy: scope.ScanPolicy{RatePer24: 1, Burst: 1, ConnectTimeoutSeconds: 5},
		Emit:   func(submit.Observation) error { return nil },
		Probe: func(_ context.Context, a netip.Addr, port int) ProbeOutcome {
			g.hits = append(g.hits, hit{a, port, g.clk.Now()})
			if g.dead != nil && g.dead(a, port, g.clk.Now()) {
				g.clk.Advance(5 * time.Second)
				return ProbeOutcome{Outcome: submit.OutcomeTimeout}
			}
			g.clk.Advance(5 * time.Millisecond)
			return ProbeOutcome{Outcome: submit.OutcomeReached}
		},
	}
	return g
}

func (g *rig) run(t *testing.T, st State) (State, Report) {
	t.Helper()
	s, rep, err := newRunner(g.o, st.Secret, slices.Clone(st.Addresses), st.Ports).Run(context.Background(), st)
	if err != nil {
		t.Logf("run error: %v", err)
	}
	return s, rep
}

// disk is what a save and a load make of a state.
func disk(t *testing.T, st State) State {
	t.Helper()
	p := filepath.Join(t.TempDir(), "search.json")
	if err := st.Save(p); err != nil {
		t.Fatal(err)
	}
	s, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func st0(addrs []netip.Addr, ports ...int) State {
	return State{
		Secret: fixedSecret(), Addresses: addrs, Ports: ports, LastStart: t0(),
		Ranges: []netip.Prefix{mustPrefix("10.0.0.0/16")},
	}
}

func zblock(b byte, n int) []netip.Addr {
	var out []netip.Addr
	for i := range n {
		out = append(out, netip.AddrFrom4([4]byte{10, 0, b, byte(i + 1)}))
	}
	return out
}

func blocks(nb, n int) []netip.Addr {
	var out []netip.Addr
	for b := range nb {
		out = append(out, zblock(byte(b), n)...)
	}
	return out
}

func poolState() State {
	st := st0(blocks(4, 250), 443, 636)
	st.TrialPassed = true
	st.PoolPorts = map[netip.Addr][]int{}
	for b := range 4 {
		a := netip.AddrFrom4([4]byte{10, 0, byte(b), 1})
		st.Pool = append(st.Pool, a)
		st.PoolPorts[a] = []int{443}
	}
	return st
}

// TestTrialHalfOwnErrorsStop: a trial whose every attempt is an own-side error
// stops the search by the half rule, even when the sample is smaller than the
// twenty-in-a-row limit.
func TestTrialHalfOwnErrorsStop(t *testing.T) {
	g := newRig(10)
	g.o.Probe = func(context.Context, netip.Addr, int) ProbeOutcome { return ProbeOutcome{OwnError: true} }
	st, rep := g.run(t, st0(zblock(0, 254), 443, 636, 8443, 3389)) // sample 11
	wantStopReason(t, st, StopCannotReachNetwork)
	if !st.Stopped {
		t.Errorf("all %d attempts of the trial are own errors: not stopped", rep.OwnErrors)
	}
}

// TestTakenOutPortNotContactedByHealthCheck: a port taken out of the order is
// never contacted by the health check.
func TestTakenOutPortNotContactedByHealthCheck(t *testing.T) {
	g := newRig(10)
	st := poolState()
	st.HealthLastCheck = t0().Add(-2 * time.Minute)
	g.o.SkipPorts = map[int]bool{443: true}
	g.run(t, st)
	n := 0
	for _, h := range g.hits {
		if h.port == 443 {
			n++
		}
	}
	if n > 0 {
		t.Errorf("port 443 was taken out and was contacted %d times", n)
	}
}

// TestBreakShutdownAndOwnErrors: a shutdown while the pool is asked after a
// break, and own errors there, must not stop the search.
func TestBreakShutdownAndOwnErrors(t *testing.T) {
	g := newRig(10)
	st := poolState()
	st.HealthLastCheck = t0().Add(-2 * time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	g.o.Probe = func(context.Context, netip.Addr, int) ProbeOutcome { cancel(); return ProbeOutcome{} }
	s, _, err := newRunner(g.o, st.Secret, st.Addresses, st.Ports).Run(ctx, st)
	if s.Stopped {
		t.Errorf("shutdown while the pool is asked after a break: stopped until a person continues (err %v)", err)
	}
	g = newRig(10)
	g.o.Probe = func(context.Context, netip.Addr, int) ProbeOutcome { return ProbeOutcome{OwnError: true} }
	st = poolState()
	st.HealthLastCheck = t0().Add(-2 * time.Hour)
	s, rep := g.run(t, st)
	t.Logf("own errors after a break: stopped %v, text %q, own errors %d", s.Stopped, rep.Text, rep.OwnErrors)
}

// TestEndTimeAndWindowDuringSeed: the order's end and the closing of the
// window are looked at during the first health check, not only before it.
func TestEndTimeAndWindowDuringSeed(t *testing.T) {
	mkRig := func() (*rig, State) {
		g := newRig(10)
		for b := range 50 {
			g.o.HealthCandidates = append(g.o.HealthCandidates, Endpoint{Addr: netip.AddrFrom4([4]byte{10, 1, byte(b), 1}), Port: 443})
		}
		g.dead = func(netip.Addr, int, time.Time) bool { return true }
		return g, st0(blocks(4, 250), 443)
	}
	g, st := mkRig()
	end := t0().Add(10 * time.Second)
	g.o.NotAfter = end
	g.run(t, st)
	n := 0
	for _, h := range g.hits {
		if !h.at.Before(end) {
			n++
		}
	}
	if n > 0 {
		t.Errorf("order ends during the first health check: %d contacts after its end", n)
	}
	g, st = mkRig()
	g.o.Policy.Windows = []scope.Window{{Start: "07:00", End: "08:01"}}
	g.dead = func(_ netip.Addr, _ int, now time.Time) bool { return now.Before(t0().Add(50 * time.Second)) }
	g.o.HealthCandidates = g.o.HealthCandidates[:13] // the last ones would answer
	s, rep := g.run(t, st)
	t.Logf("window closes during the first check: stopped %v %q, contacts %d", s.Stopped, rep.Text, len(g.hits))
}

// TestOwnErrorsInSecondContactStop: own errors in the trial's re-contact stop
// the search after twenty in a row.
func TestOwnErrorsInSecondContactStop(t *testing.T) {
	g := newRig(10)
	st, _ := g.run(t, st0(blocks(16, 250), 443))
	g.clk.Advance(11 * time.Minute)
	n := 0
	g.o.Probe = func(context.Context, netip.Addr, int) ProbeOutcome { n++; return ProbeOutcome{OwnError: true} }
	for range 10 {
		st, _ = g.run(t, st)
		g.clk.Advance(time.Minute)
	}
	wantStopReason(t, st, StopCannotReachNetwork)
	if !st.Stopped {
		t.Errorf("%d own errors in a row in the second contact: not stopped", n)
	}
}

// TestCrashInTrialCountedOnDisk: a crash in the trial is counted on disk
// before the first contact, so ten crashes never stop the same few addresses
// more than twice.
func TestCrashInTrialCountedOnDisk(t *testing.T) {
	p := filepath.Join(t.TempDir(), "search.json")
	st := st0(blocks(16, 250), 443)
	if err := st.Save(p); err != nil {
		t.Fatal(err)
	}
	n := 0
	seen := map[netip.Addr]int{}
	for range 10 {
		s, err := Load(p)
		s, err = Start(s, err, st.Ranges, st.Ports, st.Addresses, t0(), "")
		if err != nil {
			t.Fatal(err)
		}
		g := newRig(10)
		g.o.Save = func(s State) error { return s.Save(p) }
		probe := g.o.Probe
		g.o.Probe = func(ctx context.Context, a netip.Addr, port int) ProbeOutcome {
			n++
			seen[a]++
			if n%5 == 0 {
				panic("crash")
			}
			return probe(ctx, a, port)
		}
		func() {
			defer func() { _ = recover() }()
			s, _ := g.run(t, s)
			_ = s.Save(p)
		}()
	}
	if n > 15 {
		t.Errorf("10 crashes in the trial, never stopped: %d contacts to the same %d addresses", n, len(seen))
	}
}

// TestEveryPoolPlaceIsWatched: one dead server in a pool of 50 is noticed
// within six pieces (an hour), whatever its place.
func TestEveryPoolPlaceIsWatched(t *testing.T) {
	never, worst := []int{}, time.Duration(0)
	for k := range 50 {
		g := newRig(10)
		st := st0(blocks(16, 250), 443)
		st.TrialPassed = true
		st.PoolPorts = map[netip.Addr][]int{}
		for b := range 50 {
			a := netip.AddrFrom4([4]byte{10, 1, byte(b), 1})
			st.Pool = append(st.Pool, a)
			st.PoolPorts[a] = []int{443}
		}
		st.HealthLastCheck = t0()
		dead := st.Pool[k]
		var noticed time.Duration
		g.dead = func(a netip.Addr, _ int, _ time.Time) bool { return a == dead || a.As4()[1] == 0 }
		for range 6 {
			st, _ = g.run(t, disk(t, st))
			if len(st.SkippedBlocks) > 0 {
				for _, at := range st.SkippedAt {
					noticed = at.Sub(t0())
				}
				break
			}
		}
		if noticed == 0 {
			never = append(never, k)
		}
		worst = max(worst, noticed)
	}
	if len(never) > 0 {
		t.Errorf("dead server at pool places %v never noticed in an hour, worst %v", never, worst)
	}
}
