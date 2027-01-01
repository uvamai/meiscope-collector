package runner

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/scope"
)

// The policy property tests (task test:policy). Each one runs many random
// mixes of ordinary scans and a range search through one shared pacer, as the
// collector does, and checks a limit over every start.

// policyStart is one booked connection start.
type policyStart struct {
	at  time.Time
	net netip.Prefix
}

// policyClock books starts on a fixed clock: Sleep(d) records t0+d, so the
// starts are the times the pacer granted, without waiting for them.
type policyClock struct{ startClock }

// mixedStarts books n starts from a random mix of ordinary scans (the
// collector's total rate) and a search (its own max_per_second), over three
// /24 networks, all through one shared pacer.
func mixedStarts(t *testing.T, seed uint64, n int, searchRate int) []time.Time {
	t.Helper()
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)) //nolint:gosec // G404: a seeded generator on purpose, so a failing mix can be run again; it draws no secret
	clk := &policyClock{startClock{t0: time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC)}}
	shared := NewSharedPacer(clk)
	scan := newPacerShared(shared, scope.ScanPolicy{RatePer24: 1, Burst: 1}, func() bool { return false }, totalRatePerSecond)
	searchPolicy := scope.ScanPolicy{RatePer24: 1, Burst: 1}
	for range n {
		a := netip.AddrFrom4([4]byte{10, byte(rng.IntN(3)), 0, byte(1 + rng.IntN(250))}) //nolint:gosec // G115: below 256
		var err error
		if rng.IntN(2) == 0 {
			err = scan.wait(context.Background(), a)
		} else {
			err = shared.Wait(context.Background(), searchPolicy, float64(searchRate), func() bool { return false }, a)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return clk.sortedStarts()
}

// TestPolicyTotalRateSearchAndScans: ordinary scans and a search together never
// start more than 10 connections in any second, and two starts are at least
// 100 ms apart, whatever the search's max_per_second (1..10).
func TestPolicyTotalRateSearchAndScans(t *testing.T) {
	for seed := range uint64(40) {
		rate := 1 + int(seed%10) //nolint:gosec // G115: below 11
		starts := mixedStarts(t, seed, 60, rate)
		for i := 1; i < len(starts); i++ {
			if gap := starts[i].Sub(starts[i-1]); gap < time.Second/time.Duration(totalRatePerSecond) {
				t.Fatalf("seed %d: starts %d and %d are %v apart, want at least 100ms", seed, i-1, i, gap)
			}
		}
		for i := range starts {
			in := 0
			for j := i; j < len(starts) && starts[j].Sub(starts[i]) < time.Second; j++ {
				in++
			}
			if in > int(totalRatePerSecond) {
				t.Fatalf("seed %d: %d starts within one second from start %d, want at most 10", seed, in, i)
			}
		}
	}
}

// TestPolicyPerNetworkRateSearchAndScans: in each /24, ordinary scans and the
// search together start at most one connection per second (rate_per_24 1,
// burst 1), because both book the same per-network slot.
func TestPolicyPerNetworkRateSearchAndScans(t *testing.T) {
	for seed := range uint64(40) {
		rng := rand.New(rand.NewPCG(seed, 7)) //nolint:gosec // G404: a seeded generator on purpose, so a failing mix can be run again; it draws no secret
		clk := &policyClock{startClock{t0: time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC)}}
		shared := NewSharedPacer(clk)
		scan := newPacerShared(shared, scope.ScanPolicy{RatePer24: 1, Burst: 1}, func() bool { return false }, totalRatePerSecond)
		var got []policyStart
		for range 60 {
			a := netip.AddrFrom4([4]byte{10, byte(rng.IntN(3)), 0, byte(1 + rng.IntN(250))}) //nolint:gosec // G115: below 256
			before := len(clk.starts)
			var err error
			if rng.IntN(2) == 0 {
				err = scan.wait(context.Background(), a)
			} else {
				err = shared.Wait(context.Background(), scope.ScanPolicy{RatePer24: 1, Burst: 1}, 10, func() bool { return false }, a)
			}
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, policyStart{at: clk.starts[before], net: NetworkOf(a)})
		}
		byNet := map[netip.Prefix][]time.Time{}
		for _, s := range got {
			byNet[s.net] = append(byNet[s.net], s.at)
		}
		for n, times := range byNet {
			sortTimes(times)
			for i := 1; i < len(times); i++ {
				if gap := times[i].Sub(times[i-1]); gap < time.Second {
					t.Fatalf("seed %d: two starts in %v are %v apart, want at least 1s", seed, n, gap)
				}
			}
		}
	}
}

func sortTimes(ts []time.Time) {
	for i := 1; i < len(ts); i++ {
		for j := i; j > 0 && ts[j].Before(ts[j-1]); j-- {
			ts[j], ts[j-1] = ts[j-1], ts[j]
		}
	}
}

// TestPolicyOpenLimitsSearchAndScans: with many ordinary-scan and search
// connections open at once on one shared pacer, the collector never holds more
// than 16 open and never more than 2 to one address.
func TestPolicyOpenLimitsSearchAndScans(t *testing.T) {
	s := NewSharedPacer(clock.System{})
	var open atomic.Int32
	var mu sync.Mutex
	maxOpen := int32(0)
	perHost := map[netip.Addr]int{}
	maxHost := 0
	var wg sync.WaitGroup
	for i := range 200 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			a := netip.AddrFrom4([4]byte{10, byte(i % 3), 0, byte(1 + i%20)}) //nolint:gosec // G115: below 256
			if err := s.Acquire(context.Background(), a); err != nil {
				t.Errorf("acquire: %v", err)
				return
			}
			c := open.Add(1)
			mu.Lock()
			maxOpen = max(maxOpen, c)
			perHost[a]++
			maxHost = max(maxHost, perHost[a])
			mu.Unlock()
			time.Sleep(200 * time.Microsecond) // a stand-in for the connection
			mu.Lock()
			perHost[a]--
			mu.Unlock()
			open.Add(-1)
			s.Release(a)
		}(i)
	}
	wg.Wait()
	if maxOpen > maxOpenConnections || maxHost > maxPerHost {
		t.Fatalf("max open %d (limit %d), max to one address %d (limit %d)", maxOpen, maxOpenConnections, maxHost, maxPerHost)
	}
	if maxOpen < 2 {
		t.Fatalf("connections never overlapped (max %d)", maxOpen)
	}
}

// TestPolicyLimitsPinned: the limits the property tests check are the
// documented ones.
func TestPolicyLimitsPinned(t *testing.T) {
	if totalRatePerSecond != 10 || maxOpenConnections != 16 || maxPerHost != 2 || totalBurst != 1 {
		t.Fatalf("limits changed: total %v/s, open %d, per address %d, burst %v", totalRatePerSecond, maxOpenConnections, maxPerHost, totalBurst)
	}
}

// TestPolicyDelayedNetworkDoesNotHoldOthers: starts that one /24 delays keep
// their place in time and do not hold up the other networks: a busy network
// does not slow a scan of the rest.
func TestPolicyDelayedNetworkDoesNotHoldOthers(t *testing.T) {
	clk := &policyClock{startClock{t0: time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC)}}
	pc := newPacerShared(NewSharedPacer(clk), scope.ScanPolicy{RatePer24: 1, Burst: 1}, func() bool { return false }, totalRatePerSecond)
	for range 9 {
		pc.reserveBoth(netip.MustParseAddr("10.20.30.40")) // 0 s, 1 s, ... 8 s
	}
	d, _, _ := pc.reserveBoth(netip.MustParseAddr("10.20.31.40"))
	if d != 100*time.Millisecond {
		t.Fatalf("a start in another network waits %v, want 100ms (the next free total slot)", d)
	}
}
