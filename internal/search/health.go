package search

import (
	"net/netip"
	"slices"
	"time"
)

// Health is the search's health check: the pool of addresses that have
// answered in this search (at most MaxPool, preferred servers first), and the
// rule that an address is failed only when it has answered and is then silent
// twice, 30 to 60 seconds apart. It is driven by the search runner; its
// results are used only here and never sent.
type Health struct {
	// pool holds the addresses that answered, preferred (known servers) first,
	// then new finds, at most MaxPool. Its order is what the position file
	// keeps.
	pool []netip.Addr
	// preferred marks the known servers that answered the seeding; they are
	// never pushed out by a new find.
	preferred map[netip.Addr]bool
	// ports holds, per address that answered, the ports at which it did, in
	// ascending order. Only an address in here can fail, and its second check
	// asks every one of these ports.
	ports map[netip.Addr][]int
	// silent is the time of the first silence of a pool address, pending a
	// second silence 30 to 60 seconds later.
	silent map[netip.Addr]time.Time
	// failed maps a failed address to when it failed.
	failed map[netip.Addr]time.Time
	// askedAt maps a pool address to when the check last asked it; only
	// addresses asked in the last three minutes count towards the stop rule.
	askedAt map[netip.Addr]time.Time
	// skipped maps a skipped block to when it was skipped.
	skipped map[netip.Prefix]time.Time
	// lastCheck is when the health check last ran; the zero value means it has
	// not run in this search yet.
	lastCheck time.Time
}

// NewHealth returns an empty health check.
func NewHealth() *Health {
	return &Health{
		preferred: map[netip.Addr]bool{},
		ports:     map[netip.Addr][]int{},
		silent:    map[netip.Addr]time.Time{},
		failed:    map[netip.Addr]time.Time{},
		askedAt:   map[netip.Addr]time.Time{},
		skipped:   map[netip.Prefix]time.Time{},
	}
}

// SetPool restores the pool from the position file, keeping its order.
func (h *Health) SetPool(pool []netip.Addr) { h.pool = slices.Clone(pool) }

// SetPoolPorts restores the ports each pool address answered at.
func (h *Health) SetPoolPorts(ports map[netip.Addr][]int) {
	for a, ps := range ports {
		h.ports[a] = slices.Clone(ps)
	}
}

// PoolPorts returns, per pool address, the ports at which it answered, for the
// position file.
func (h *Health) PoolPorts() map[netip.Addr][]int {
	out := make(map[netip.Addr][]int, len(h.pool))
	for _, a := range h.pool {
		if ps := h.ports[a]; len(ps) > 0 {
			out[a] = slices.Clone(ps)
		}
	}
	return out
}

// Pool returns the current pool, in the order the addresses joined. It is a
// copy, so the caller may remove addresses while walking it.
func (h *Health) Pool() []netip.Addr { return slices.Clone(h.pool) }

// Seed records that a known server (a candidate) answered at port during the
// seeding. It becomes preferred: new finds never push it out.
func (h *Health) Seed(a netip.Addr, port int) {
	h.notePort(a, port)
	if h.preferred[a] {
		return
	}
	h.preferred[a] = true
	if len(h.pool) < MaxPool {
		h.pool = append(h.pool, a)
	}
}

// AddAnswered records that a answered at port during the search and joins it
// to the pool as a new find, up to MaxPool. New finds only fill the pool up,
// so a client computer does not push out a server that was there first.
func (h *Health) AddAnswered(a netip.Addr, port int) {
	h.notePort(a, port)
	delete(h.silent, a)
	if h.preferred[a] || h.inPool(a) {
		return
	}
	if len(h.pool) < MaxPool {
		h.pool = append(h.pool, a)
	}
}

// NoteAnswer clears any pending silence for a (it answered again) and records
// the port it answered at.
func (h *Health) NoteAnswer(a netip.Addr, port int) {
	h.notePort(a, port)
	delete(h.silent, a)
}

// AnsweredPorts returns the ports at which a answered, in ascending order.
func (h *Health) AnsweredPorts(a netip.Addr) []int { return h.ports[a] }

func (h *Health) notePort(a netip.Addr, port int) {
	ps := h.ports[a]
	i, ok := slices.BinarySearch(ps, port)
	if ok {
		return
	}
	h.ports[a] = slices.Insert(ps, i, port)
}

func (h *Health) inPool(a netip.Addr) bool {
	for _, p := range h.pool {
		if p == a {
			return true
		}
	}
	return false
}

// NoteSilent records that a was silent now. It reports whether this is the
// second silence 30 to 60 seconds after the first: the caller then asks every
// port that answered, and fails a only when all of them are silent.
func (h *Health) NoteSilent(a netip.Addr, now time.Time) bool {
	prev, ok := h.silent[a]
	if ok {
		gap := now.Sub(prev)
		if gap >= SilenceMin && gap <= SilenceMax {
			delete(h.silent, a)
			return true
		}
	}
	h.silent[a] = now
	return false
}

// Fail marks a as failed now. The caller removes it from the pool and skips
// its block separately.
func (h *Health) Fail(a netip.Addr, now time.Time) {
	h.failed[a] = now
	delete(h.silent, a)
}

// Remove takes a failed address out of the pool. It keeps the failure and the
// ask time, so the stop rule can still count them after the address left the
// pool.
func (h *Health) Remove(a netip.Addr) {
	for i, p := range h.pool {
		if p == a {
			h.pool = append(h.pool[:i], h.pool[i+1:]...)
			return
		}
	}
}

// Failed returns the addresses that have failed in this search.
func (h *Health) Failed() []netip.Addr {
	out := make([]netip.Addr, 0, len(h.failed))
	for a := range h.failed {
		out = append(out, a)
	}
	return out
}

// Ask records that the check asked a now.
func (h *Health) Ask(a netip.Addr, now time.Time) { h.askedAt[a] = now }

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

// Stopped reports whether the whole search must stop now: half or more of at
// least four addresses failed, or all of two or three. One failed address
// never stops the search. Only addresses the check asked in the last three
// minutes count.
func (h *Health) Stopped(now time.Time) bool {
	recent := 0
	failed := 0
	for a, at := range h.askedAt {
		if now.Sub(at) > 3*time.Minute {
			continue
		}
		recent++
		if _, ok := h.failed[a]; ok {
			failed++
		}
	}
	if recent >= 4 {
		return failed*2 >= recent
	}
	return recent >= 2 && failed == recent
}

// LastCheck returns when the health check last ran (zero if never).
func (h *Health) LastCheck() time.Time { return h.lastCheck }

// MarkChecked records that the health check ran now.
func (h *Health) MarkChecked(now time.Time) { h.lastCheck = now }

// Due reports whether the health check must run now: it has never run, the
// clock was set back, or at least interval has passed since the last check.
func (h *Health) Due(now time.Time, interval time.Duration) bool {
	if h.lastCheck.IsZero() {
		return true
	}
	if now.Before(h.lastCheck) {
		return true // the clock was set back
	}
	return !now.Before(h.lastCheck.Add(interval))
}

// Continue resets the counts that "continue search" clears: the failed set,
// the pending silences, the asked-at times and the recent skips, so the counts
// for "half of at least four" and "three blocks" start again at zero. Skipped
// blocks stay skipped (the runner keeps them in the state), and the pool keeps
// its addresses.
func (h *Health) Continue() {
	clear(h.silent)
	clear(h.failed)
	clear(h.askedAt)
	clear(h.skipped)
}
