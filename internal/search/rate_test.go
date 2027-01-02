package search

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/runner"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// acceptListener is a loopback server that records the time of every accept
// and runs handle for each connection, so a test can measure on the listener
// side how fast connections arrive and how many are open at once. A nil
// handle closes the connection at once.
type acceptListener struct {
	ln     net.Listener
	handle func(net.Conn)

	mu      sync.Mutex
	accepts []time.Time
	open    int
}

func newAcceptListener(t *testing.T, handle func(net.Conn)) *acceptListener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &acceptListener{ln: ln, handle: handle}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			l.mu.Lock()
			l.accepts = append(l.accepts, time.Now())
			l.open++
			l.mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { _ = c.Close() }()
				defer func() {
					l.mu.Lock()
					l.open--
					l.mu.Unlock()
				}()
				_ = c.SetDeadline(time.Now().Add(20 * time.Second))
				if l.handle != nil {
					l.handle(c)
				}
			}()
		}
	}()
	t.Cleanup(func() { _ = ln.Close(); wg.Wait() })
	return l
}

func (l *acceptListener) addr() string { return l.ln.Addr().String() }

func (l *acceptListener) port() int { return l.ln.Addr().(*net.TCPAddr).Port }

func (l *acceptListener) acceptsN() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.accepts)
}

// waitAccepts blocks until the listener has recorded at least n accepts, so a
// test does not read the count before the listener's accept loop has finished
// recording the last connection.
func (l *acceptListener) waitAccepts(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for l.acceptsN() < n && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
}

func (l *acceptListener) openN() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.open
}

// maxInWindow returns the most accepts that fall in any window of length d.
func (l *acceptListener) maxInWindow(d time.Duration) int {
	l.mu.Lock()
	ts := slices.Clone(l.accepts)
	l.mu.Unlock()
	slices.SortFunc(ts, func(a, b time.Time) int { return a.Compare(b) })
	best, j := 0, 0
	for i := range ts {
		for ts[i].Sub(ts[j]) > d {
			j++
		}
		best = max(best, i-j+1)
	}
	return best
}

// dialOnce dials the listener's address once and reports a refused outcome, so
// the listener side counts every connection the search starts.
func (l *acceptListener) dialOnce(ctx context.Context) ProbeOutcome {
	d := net.Dialer{}
	c, err := d.DialContext(ctx, "tcp", l.addr())
	if err != nil {
		return ProbeOutcome{Outcome: submit.OutcomeTimeout}
	}
	_ = c.Close()
	return ProbeOutcome{Outcome: submit.OutcomeRefused}
}

// TestSearchRateNeverExceedsPerSecond: a search run at N connections per
// second never opens more than N+1 in any one-second window, measured by the
// listener side. The total rate (max_per_second) is the binding limit because
// every address is in its own /24.
func TestSearchRateNeverExceedsPerSecond(t *testing.T) {
	for _, rate := range []int{1, 10} {
		n := map[int]int{1: 4, 10: 20}[rate]
		t.Run("rate="+strconv.Itoa(rate), func(t *testing.T) {
			addrs := addrsN(n)
			l := newAcceptListener(t, nil)
			o := baseOptions(clock.System{}, func(ctx context.Context, _ netip.Addr, _ int) ProbeOutcome {
				return l.dialOnce(ctx)
			}, &obsSink{})
			o.Pacing = runner.NewSharedPacer(clock.System{})
			o.MaxPerSecond = rate
			r := newRunner(o, fixedSecret(), addrs, []int{443})
			_, rep, err := r.Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Attempts != n {
				t.Fatalf("attempts %d, want %d", rep.Attempts, n)
			}
			l.waitAccepts(t, n)
			if got := l.acceptsN(); got != n {
				t.Fatalf("listener saw %d connections, want %d", got, n)
			}
			if m := l.maxInWindow(time.Second); m > rate+1 {
				t.Fatalf("rate %d/s: %d connections in a one-second window, want at most %d", rate, m, rate+1)
			}
		})
	}
}

// TestSearchAndScanShareOneRate: a search and an ordinary scan driven by one
// shared pacer do not together go over the single total rate. The ordinary
// runner's pacer is handed to the search, so both reserve from the same total.
func TestSearchAndScanShareOneRate(t *testing.T) {
	l := newAcceptListener(t, nil)
	ordinary := runner.New(runner.Options{})
	shared := ordinary.SharedPacer()

	var tgts []scope.Target
	for range 40 {
		tgts = append(tgts, scope.Target{Host: "127.0.0.1", Port: l.port()})
	}
	sc := &scope.Scope{
		ID: "scan", TenantID: "tenant", Version: 1, Targets: tgts,
		Policy: scope.ScanPolicy{RatePer24: 1000, Burst: 1000, ConnectTimeoutSeconds: 2, CanaryPercent: 100},
	}

	addrs := addrsN(20)
	sr := newRunner(Options{
		Clock:        clock.System{},
		Pacing:       shared,
		MaxPerSecond: 10,
		Policy:       scope.ScanPolicy{RatePer24: 1, Burst: 1},
		Probe:        func(ctx context.Context, _ netip.Addr, _ int) ProbeOutcome { return l.dialOnce(ctx) },
		Emit:         (&obsSink{}).emit,
	}, fixedSecret(), addrs, []int{443})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = ordinary.Run(ctx, sc, func(submit.Observation) {})
	}()
	go func() {
		defer wg.Done()
		_, _, _ = sr.Run(ctx, State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true})
	}()
	wg.Wait()

	l.waitAccepts(t, 60)
	if got := l.acceptsN(); got != 60 {
		t.Fatalf("combined run made %d connections, want 60 (40 scan + 20 search)", got)
	}
	if m := l.maxInWindow(time.Second); m > 11 {
		t.Fatalf("combined rate: %d connections in a one-second window, want at most 11", m)
	}
}
