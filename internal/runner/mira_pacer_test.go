package runner

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/scope"
)

func TestMiraTotalPerSecond(t *testing.T) {
	for _, rate := range []float64{1, 10} {
		clk := &startClock{t0: time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC)}
		s := NewSharedPacer(clk)
		for i := range 40 {
			a := netip.AddrFrom4([4]byte{10, byte(i), 0, 1})
			_ = s.Wait(context.Background(), scope.ScanPolicy{RatePer24: 1, Burst: 1}, rate, func() bool { return false }, a)
		}
		n := 0
		for _, x := range clk.sortedStarts() {
			if x.Sub(clk.t0) < time.Second {
				n++
			}
		}
		t.Logf("total rate %v/s: %d starts in the first second", rate, n)
		if float64(n) > rate {
			t.Errorf("rate %v: %d starts in one second", rate, n)
		}
	}
}

func TestMiraBackoffLeaksIntoSearch(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC))
	s := NewSharedPacer(clk)
	a := netip.MustParseAddr("10.0.0.1")
	normal := newPacerShared(s, scope.ScanPolicy{RatePer24: 1, Burst: 1}, func() bool { return false }, 10)
	for range 6 {
		_ = normal.wait(context.Background(), a)
		normal.record(a, true)
	}
	clk.Advance(24 * time.Hour)
	t0 := clk.Now()
	for range 10 {
		_ = s.Wait(context.Background(), scope.ScanPolicy{RatePer24: 1, Burst: 1}, 10, func() bool { return false }, a)
	}
	if d := clk.Now().Sub(t0); d > 10*time.Second {
		t.Errorf("10 search starts one day after a normal scan with 6 timeouts take %v, want 9 s", d)
	}
}

// TestMiraBackoffAcrossRuns: the back-off of one ordinary run must not carry
// into the next ordinary run of the same scope.
func TestMiraBackoffAcrossRuns(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC))
	shared := NewSharedPacer(clk)
	a := netip.MustParseAddr("10.0.0.1")
	run := func() time.Duration {
		pc := newPacerShared(shared, scope.ScanPolicy{RatePer24: 1, Burst: 1}, func() bool { return false }, totalRatePerSecond)
		start := clk.Now()
		for range 6 {
			_ = pc.wait(context.Background(), a)
			pc.record(a, true)
		}
		return clk.Now().Sub(start)
	}
	first := run()
	clk.Advance(24 * time.Hour)
	second := run()
	if second > first+time.Second {
		t.Errorf("the second run takes %v, the first %v: back-off carried between runs", second, first)
	}
}
