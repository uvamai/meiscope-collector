package search

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

func t0() time.Time { return time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC) }

// TestHealthPoolPrefersServers: a preferred server is never pushed out by a new
// find; new finds only fill the pool up to MaxPool.
func TestHealthPoolPrefersServers(t *testing.T) {
	h := NewHealth()
	server := addr("10.20.0.1")
	client := addr("10.20.0.2")
	h.Seed(server, 443)
	h.AddAnswered(client, 443)
	if !slices.Equal(h.Pool(), []netip.Addr{server, client}) {
		t.Fatalf("pool %v, want server first", h.Pool())
	}
	// A new find for an address already in the pool does not duplicate it.
	h.AddAnswered(client, 636)
	if len(h.Pool()) != 2 {
		t.Fatalf("pool %v, want 2", h.Pool())
	}
}

// TestHealthPoolCapped: the pool holds at most MaxPool addresses.
func TestHealthPoolCapped(t *testing.T) {
	h := NewHealth()
	for i := range MaxPool + 5 {
		h.AddAnswered(netip.AddrFrom4([4]byte{10, 20, byte(i >> 8), byte(i)}), 443)
	}
	if len(h.Pool()) != MaxPool {
		t.Fatalf("pool has %d, want %d", len(h.Pool()), MaxPool)
	}
}

// TestHealthNoteSilentTwice: the second silence 30 to 60 seconds after the
// first fails the address; outside that window it does not.
func TestHealthNoteSilentTwice(t *testing.T) {
	h := NewHealth()
	a := addr("10.20.0.1")
	now := t0()
	if h.NoteSilent(a, now) {
		t.Fatal("first silence reported as second")
	}
	if h.NoteSilent(a, now.Add(29*time.Second)) {
		t.Fatal("a silence 29 s later reported as the second")
	}
	if !h.NoteSilent(a, now.Add(29*time.Second).Add(30*time.Second)) {
		t.Fatal("a silence 30 s after the first was not reported as the second")
	}
}

// TestHealthNoteSilentWindow: only a gap of 30 to 60 seconds counts.
func TestHealthNoteSilentWindow(t *testing.T) {
	h := NewHealth()
	a := addr("10.20.0.1")
	now := t0()
	h.NoteSilent(a, now)
	if h.NoteSilent(a, now.Add(61*time.Second)) {
		t.Fatal("a silence 61 s later reported as the second")
	}
	h2 := NewHealth()
	h2.NoteSilent(a, now)
	if !h2.NoteSilent(a, now.Add(60*time.Second)) {
		t.Fatal("a silence exactly 60 s later was not reported as the second")
	}
}

// TestHealthFailAndRemove: a failed address leaves the pool.
func TestHealthFailAndRemove(t *testing.T) {
	h := NewHealth()
	a := addr("10.20.0.1")
	h.Seed(a, 443)
	h.Fail(a, t0())
	if !slices.Contains(h.Failed(), a) {
		t.Fatalf("failed does not hold %v", a)
	}
	h.Remove(a)
	if slices.Contains(h.Pool(), a) {
		t.Fatalf("a failed address is still in the pool")
	}
}

// TestHealthStoppedAllOfTwoOrThree: when every recently asked address failed,
// the search stops.
func TestHealthStoppedAllOfTwoOrThree(t *testing.T) {
	h := NewHealth()
	now := t0()
	a, b := addr("10.20.0.1"), addr("10.20.0.2")
	for _, x := range []netip.Addr{a, b} {
		h.Seed(x, 443)
		h.Ask(x, now)
		h.Fail(x, now)
	}
	if !h.Stopped(now) {
		t.Fatal("two of two failed did not stop")
	}
}

// TestHealthStoppedHalfOfFour: half or more of at least four recently asked
// addresses failed stops the search; less than half does not.
func TestHealthStoppedHalfOfFour(t *testing.T) {
	now := t0()
	as := []netip.Addr{addr("10.20.0.1"), addr("10.20.0.2"), addr("10.20.0.3"), addr("10.20.0.4")}
	h := NewHealth()
	for _, a := range as {
		h.Seed(a, 443)
		h.Ask(a, now)
	}
	h.Fail(as[0], now)
	h.Fail(as[1], now)
	if !h.Stopped(now) {
		t.Fatal("two of four failed did not stop")
	}
	h2 := NewHealth()
	for _, a := range as {
		h2.Seed(a, 443)
		h2.Ask(a, now)
	}
	h2.Fail(as[0], now)
	if h2.Stopped(now) {
		t.Fatal("one of four failed stopped")
	}
}

// TestHealthStoppedIgnoresOldAsks: only addresses asked in the last three
// minutes count.
func TestHealthStoppedIgnoresOldAsks(t *testing.T) {
	h := NewHealth()
	now := t0()
	a, b := addr("10.20.0.1"), addr("10.20.0.2")
	h.Seed(a, 443)
	h.Seed(b, 443)
	h.Ask(a, now.Add(-4*time.Minute))
	h.Ask(b, now.Add(-4*time.Minute))
	h.Fail(a, now.Add(-4*time.Minute))
	h.Fail(b, now.Add(-4*time.Minute))
	if h.Stopped(now) {
		t.Fatal("failures asked more than 3 minutes ago stopped")
	}
}

// TestHealthTooManySkips: three blocks skipped within 10 minutes stop the
// search.
func TestHealthTooManySkips(t *testing.T) {
	h := NewHealth()
	now := t0()
	h.SkipBlock(mustPrefix("10.20.0.0/24"), now.Add(-9*time.Minute))
	h.SkipBlock(mustPrefix("10.20.1.0/24"), now.Add(-8*time.Minute))
	if h.TooManySkips(now) {
		t.Fatal("two skips stopped")
	}
	h.SkipBlock(mustPrefix("10.20.2.0/24"), now.Add(-7*time.Minute))
	if !h.TooManySkips(now) {
		t.Fatal("three skips did not stop")
	}
}

// TestHealthContinueResets: continue clears the failures, the silences and the
// recent skips, so the stop counts start again at zero, but keeps the pool.
func TestHealthContinueResets(t *testing.T) {
	h := NewHealth()
	now := t0()
	a := addr("10.20.0.1")
	h.Seed(a, 443)
	h.Ask(a, now)
	h.Fail(a, now)
	h.SkipBlock(mustPrefix("10.20.0.0/24"), now)
	h.SkipBlock(mustPrefix("10.20.1.0/24"), now)
	h.SkipBlock(mustPrefix("10.20.2.0/24"), now)
	h.Continue()
	if len(h.Failed()) != 0 || h.Stopped(now) {
		t.Fatalf("continue did not clear the failures: %v", h.Failed())
	}
	if !slices.Equal(h.Pool(), []netip.Addr{a}) {
		t.Fatalf("continue lost the pool: %v", h.Pool())
	}
	if h.TooManySkips(now) {
		t.Fatalf("continue kept the recent skips")
	}
}
