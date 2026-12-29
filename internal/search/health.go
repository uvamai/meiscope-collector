package search

import (
	"net/netip"
	"time"
)

// Health is the search's health check: the pool of addresses that have
// answered in this search (at most MaxPool), and the rule that a pool address
// is failed when it is silent twice, 30 to 60 seconds apart. It is driven by
// the search runner; its results are used only here and never sent.
type Health struct {
	pool    []netip.Addr
	silent  map[netip.Addr]time.Time // last silence of a pool address
	failed  map[netip.Addr]bool
	skipped map[netip.Prefix]time.Time // blocks skipped, and when
}

// NewHealth returns an empty health check.
func NewHealth() *Health {
	return &Health{
		silent:  map[netip.Addr]time.Time{},
		failed:  map[netip.Addr]bool{},
		skipped: map[netip.Prefix]time.Time{},
	}
}

// Pool returns the current pool, in the order the addresses joined.
func (h *Health) Pool() []netip.Addr { return h.pool }

// AddAnswered adds an address that has answered to the pool, up to MaxPool.
// New finds only fill the pool up; the runner hands them over in the order it
// found them, so a client computer does not push out a server that was there
// first.
func (h *Health) AddAnswered(a netip.Addr) {
	for _, p := range h.pool {
		if p == a {
			return
		}
	}
	if len(h.pool) >= MaxPool {
		return
	}
	h.pool = append(h.pool, a)
}

// NoteAnswer clears any silence for a: the address answered again.
func (h *Health) NoteAnswer(a netip.Addr) { delete(h.silent, a) }

// NoteSilent records that a was silent now. It reports whether this is the
// second silence 30 to 60 seconds after the first, which fails the address: it
// has answered in this search and is now silent twice.
func (h *Health) NoteSilent(a netip.Addr, now time.Time) bool {
	prev, ok := h.silent[a]
	if ok {
		gap := now.Sub(prev)
		if gap >= SilenceMin && gap <= SilenceMax {
			delete(h.silent, a)
			h.failed[a] = true
			return true
		}
	}
	h.silent[a] = now
	return false
}

// Remove takes a failed address out of the pool. Its block is skipped
// separately (SkipBlock).
func (h *Health) Remove(a netip.Addr) {
	delete(h.failed, a)
	for i, p := range h.pool {
		if p == a {
			h.pool = append(h.pool[:i], h.pool[i+1:]...)
			return
		}
	}
}

// Failed reports the addresses that have failed in this search.
func (h *Health) Failed() []netip.Addr {
	out := make([]netip.Addr, 0, len(h.failed))
	for a := range h.failed {
		out = append(out, a)
	}
	return out
}

// SkipBlock records that a block was skipped now (its health check failed).
func (h *Health) SkipBlock(p netip.Prefix, now time.Time) { h.skipped[p] = now }

// TooManySkips reports whether three blocks were skipped within 10 minutes,
// which stops the search.
func (h *Health) TooManySkips(now time.Time) bool {
	recent := 0
	for _, at := range h.skipped {
		if now.Sub(at) <= 10*time.Minute {
			recent++
		}
	}
	return recent >= 3
}

// Stopped reports whether the whole search must stop: half or more of at least
// four pool addresses failed, or all of two or three.
func (h *Health) Stopped() bool {
	n := len(h.failed)
	if n < 2 {
		return false
	}
	if n <= 3 {
		return n == len(h.pool)+n // all of two or three: every pool address failed
	}
	return n*2 >= len(h.pool)+n // half or more of at least four
}
