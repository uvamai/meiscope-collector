package runner

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/scope"
)

// TestSharedPacerCarriesRateAcrossRuns: the per-network arrival time carries
// over from one run to the next, so a second run cannot start at the border of
// the first.
func TestSharedPacerCarriesRateAcrossRuns(t *testing.T) {
	clk := &startClock{t0: time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC)}
	shared := NewSharedPacer(clk)
	policy := scope.ScanPolicy{RatePer24: 1, Burst: 1}
	a := netip.MustParseAddr("10.0.0.1")

	first := newPacerShared(shared, policy, func() bool { return false }, totalRatePerSecond)
	second := newPacerShared(shared, policy, func() bool { return false }, totalRatePerSecond)
	if err := first.wait(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	if err := second.wait(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	starts := clk.sortedStarts()
	want := []time.Time{clk.t0, clk.t0.Add(time.Second)}
	if len(starts) != 2 || !starts[0].Equal(want[0]) || !starts[1].Equal(want[1]) {
		t.Fatalf("starts %v, want %v (the second run waits a full interval)", starts, want)
	}
}

// TestSharedPacerTotalRate: the collector-wide total rate spaces out starts
// across every network once the burst is spent.
func TestSharedPacerTotalRate(t *testing.T) {
	clk := &startClock{t0: time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC)}
	shared := NewSharedPacer(clk)
	// A high per-/24 rate so only the total rate limits.
	pc := newPacerShared(shared, scope.ScanPolicy{RatePer24: 1000, Burst: 1000}, func() bool { return false }, totalRatePerSecond)
	for i := range 11 {
		a := netip.AddrFrom4([4]byte{10, byte(i & 0xff), 0, 1}) // a fresh /24 each time
		if err := pc.wait(context.Background(), a); err != nil {
			t.Fatal(err)
		}
	}
	starts := clk.sortedStarts()
	if len(starts) != 11 {
		t.Fatalf("%d starts, want 11", len(starts))
	}
	// One start at once, then one per interval: the total never exceeds its
	// rate, whatever max_per_second says.
	if gap := starts[1].Sub(starts[0]); gap != 100*time.Millisecond {
		t.Fatalf("the second start is %v later, want 100ms", gap)
	}
}

// TestPerHostCap: no address ever has more than maxPerHost connections open at
// once, whatever the number of goroutines, held across the shared pacer.
func TestPerHostCap(t *testing.T) {
	s := NewSharedPacer(clock.System{})
	a := netip.MustParseAddr("10.0.0.1")

	var cur, maxConc atomic.Int32
	var mu sync.Mutex
	recordMax := func(c int32) {
		mu.Lock()
		if c > maxConc.Load() {
			maxConc.Store(c)
		}
		mu.Unlock()
	}

	const n = 64
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.Acquire(context.Background(), a); err != nil {
				t.Errorf("acquire: %v", err)
				return
			}
			c := cur.Add(1)
			recordMax(c)
			time.Sleep(time.Microsecond) // a stand-in for the dial
			cur.Add(-1)
			s.Release(a)
		}()
	}
	wg.Wait()
	if got := maxConc.Load(); got > maxPerHost {
		t.Fatalf("max open connections to one address %d, want at most %d", got, maxPerHost)
	}
	if got := maxConc.Load(); got < 2 {
		t.Fatalf("connections never overlapped (max %d)", got)
	}
}

// TestGlobalOpenCap: the whole collector never has more than maxOpenConnections
// open at once, across many addresses.
func TestGlobalOpenCap(t *testing.T) {
	s := NewSharedPacer(clock.System{})

	var cur, maxConc atomic.Int32
	var mu sync.Mutex
	recordMax := func(c int32) {
		mu.Lock()
		if c > maxConc.Load() {
			maxConc.Store(c)
		}
		mu.Unlock()
	}

	const n = 64
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			a := netip.AddrFrom4([4]byte{10, byte(i), 0, 1}) //nolint:gosec // G115: i is below 256; a fresh address each
			if err := s.Acquire(context.Background(), a); err != nil {
				t.Errorf("acquire: %v", err)
				return
			}
			c := cur.Add(1)
			recordMax(c)
			time.Sleep(time.Microsecond)
			cur.Add(-1)
			s.Release(a)
		}(i)
	}
	wg.Wait()
	if got := maxConc.Load(); got > maxOpenConnections {
		t.Fatalf("max open connections %d, want at most %d", got, maxOpenConnections)
	}
}

// TestAcquireCancelled: an Acquire that cannot take a slot returns ctx.Err
// instead of holding the collector.
func TestAcquireCancelled(t *testing.T) {
	s := NewSharedPacer(clock.System{})
	a := netip.MustParseAddr("10.0.0.1")
	// Fill the per-host cap.
	for range maxPerHost {
		if err := s.Acquire(context.Background(), a); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Acquire(ctx, a); err == nil {
		t.Fatal("a cancelled acquire returned nil")
	}
	for range maxPerHost {
		s.Release(a)
	}
}
