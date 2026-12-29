package runner

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/scope"
)

// Pacing errors: the attempt was not made.
var (
	ErrPaused       = errors.New("runner: paused")
	ErrOutsideScope = errors.New("runner: address is on the scope's deny list")
	ErrOutsideTime  = errors.New("runner: outside the scope's scan window")
)

// maxBackoffShift caps the back-off at 32 times the base interval.
const maxBackoffShift = 5

// The fixed rates a search is held to, whatever the order says. The order can
// only be gentler. They are also the collector's own total for every normal
// scan: one shared counter covers searches, normal scans and health checks.
const (
	// totalRatePerSecond is the most new connections per second in the whole
	// collector.
	totalRatePerSecond = 10.0
	// totalBurst is how many connections may start at once before the total
	// rate spaces them out: one, so the total never exceeds max_per_second.
	totalBurst = 1
	// maxOpenConnections is the most connections open at once in the whole
	// collector.
	maxOpenConnections = 16
	// maxPerHost is the most connections one address may have open at once,
	// in any scan, held in shared process state.
	maxPerHost = 2
)

// SharedPacer is the collector-wide pacing state: the per-network arrival
// times, the total rate and the open-connection limits. The Runner and the
// search runner share one, so two runs cannot both start at a rate boundary,
// and no address ever has more than maxPerHost connections open at once
// whatever starts them. One SharedPacer covers searches, normal scans and
// health checks.
type SharedPacer struct {
	clk clock.Clock

	mu      sync.Mutex
	nets    map[netip.Prefix]*netState
	total   time.Time // theoretical arrival time of the total rate
	open    chan struct{}
	perHost map[netip.Addr]*hostSem
}

type netState struct {
	tat time.Time // GCRA theoretical arrival time
}

// hostSem caps one address's open connections at maxPerHost.
type hostSem struct {
	ch chan struct{}
}

// NewSharedPacer returns a fresh shared pacer over clk.
func NewSharedPacer(clk clock.Clock) *SharedPacer {
	return &SharedPacer{
		clk:     clk,
		nets:    map[netip.Prefix]*netState{},
		open:    make(chan struct{}, maxOpenConnections),
		perHost: map[netip.Addr]*hostSem{},
	}
}

// pacer spaces connection starts per /24 and in total for one run. Its
// SharedPacer may be shared across runs so the per-network arrival times carry
// over. The back-off failures are per run: a new run begins fresh, and a
// search's own pacer never inherits them.
type pacer struct {
	shared    *SharedPacer
	policy    scope.ScanPolicy
	deny      deny
	paused    func() bool
	totalRate float64

	mu       sync.Mutex
	failures map[netip.Prefix]int // consecutive timeouts per network, this run
}

func newPacer(clk clock.Clock, policy scope.ScanPolicy, paused func() bool) *pacer {
	return newPacerShared(NewSharedPacer(clk), policy, paused, totalRatePerSecond)
}

func newPacerShared(shared *SharedPacer, policy scope.ScanPolicy, paused func() bool, totalRate float64) *pacer {
	return &pacer{shared: shared, policy: policy, deny: parseDeny(policy.Deny), paused: paused, totalRate: totalRate, failures: map[netip.Prefix]int{}}
}

// totalRateFor returns the total rate of one scope's run: a search runs at its
// own max_per_second (already 1..10), a normal scan at the collector's fixed
// total.
func totalRateFor(sc *scope.Scope) float64 {
	if sc.Search != nil {
		return float64(sc.Search.MaxPerSecond)
	}
	return totalRatePerSecond
}

// NetworkOf is the rate-limit key of a: its /24 or /64.
func NetworkOf(a netip.Addr) netip.Prefix {
	a = a.Unmap()
	bits := 64
	if a.Is4() {
		bits = 24
	}
	p, _ := a.Prefix(bits)
	return p
}

// wait blocks until a connection to a may start, or refuses it.
func (p *pacer) wait(ctx context.Context, a netip.Addr) error {
	if p.deny.addr(a) {
		return ErrOutsideScope // a listed name resolved into a denied network
	}
	if err := p.check(); err != nil {
		return err
	}
	d, booked := p.reserve(a)
	td, tBooked := p.reserveTotal()
	d = max(d, td)
	if err := p.shared.clk.Sleep(ctx, d); err != nil {
		p.release(a, booked)
		p.releaseTotal(tBooked)
		return err
	}
	if err := p.check(); err != nil { // a pause or the window may have closed while waiting
		p.release(a, booked)
		p.releaseTotal(tBooked)
		return err
	}
	return nil
}

func (p *pacer) check() error {
	if p.paused() {
		return ErrPaused
	}
	if !p.policy.InWindow(p.shared.clk.Now()) {
		return ErrOutsideTime
	}
	return nil
}

// reserve books the next start in a's network and returns how long to wait
// for it (GCRA: at most Burst starts at once, then one per interval), and
// the booking, for release.
func (p *pacer) reserve(a netip.Addr) (time.Duration, booking) {
	k := NetworkOf(a)
	p.mu.Lock()
	shift := p.failures[k]
	p.mu.Unlock()
	p.shared.mu.Lock()
	defer p.shared.mu.Unlock()
	st := p.shared.nets[k]
	if st == nil {
		st = &netState{}
		p.shared.nets[k] = st
	}
	iv := time.Duration(float64(time.Second) / p.policy.RatePer24)
	iv <<= min(shift, maxBackoffShift)
	now := p.shared.clk.Now()
	if st.tat.Before(now) {
		st.tat = now
	}
	st.tat = st.tat.Add(iv)
	wait := st.tat.Sub(now) - time.Duration(p.policy.Burst)*iv
	return max(wait, 0), booking{tat: st.tat, iv: iv}
}

// reserveTotal books the next start in the collector-wide total rate and
// returns how long to wait for it and the booking, for release.
func (p *pacer) reserveTotal() (time.Duration, booking) {
	p.shared.mu.Lock()
	defer p.shared.mu.Unlock()
	iv := time.Duration(float64(time.Second) / p.totalRate)
	now := p.shared.clk.Now()
	if p.shared.total.Before(now) {
		p.shared.total = now
	}
	p.shared.total = p.shared.total.Add(iv)
	wait := p.shared.total.Sub(now) - time.Duration(totalBurst)*iv
	return max(wait, 0), booking{tat: p.shared.total, iv: iv}
}

// booking is one reservation: the arrival time it set and its interval.
type booking struct {
	tat time.Time
	iv  time.Duration
}

// release gives back a reservation whose connection never started (the wait
// was cancelled, or a pause or the window closed meanwhile), so the next
// target in the network does not wait for an unused slot. Only the latest
// booking is given back: rewinding past a later booking would let two starts
// share a slot and exceed the rate.
func (p *pacer) release(a netip.Addr, b booking) {
	p.shared.mu.Lock()
	defer p.shared.mu.Unlock()
	if st := p.shared.nets[NetworkOf(a)]; st != nil && st.tat.Equal(b.tat) {
		st.tat = st.tat.Add(-b.iv)
	}
}

// releaseTotal gives back a total reservation that never started.
func (p *pacer) releaseTotal(b booking) {
	p.shared.mu.Lock()
	defer p.shared.mu.Unlock()
	if p.shared.total.Equal(b.tat) {
		p.shared.total = p.shared.total.Add(-b.iv)
	}
}

// record feeds an attempt's outcome back: timeouts back off the network,
// anything else that answered resets it. The back-off lives on the run's own
// pacer, so it does not leak into a later run or into a search.
func (p *pacer) record(a netip.Addr, timedOut bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if timedOut {
		p.failures[NetworkOf(a)]++
	} else {
		p.failures[NetworkOf(a)] = 0
	}
}

// Wait books and waits for one connection to a under the given policy and
// total rate, for callers outside the runner (the search runner, the health
// check).
func (s *SharedPacer) Wait(ctx context.Context, policy scope.ScanPolicy, totalRate float64, paused func() bool, a netip.Addr) error {
	return newPacerShared(s, policy, paused, totalRate).wait(ctx, a)
}

// Acquire books an open connection to a, blocking until the per-host and the
// collector-wide limits allow it, or until ctx ends. The per-host slot is taken
// first, so two open connections to one address do not hold every collector
// slot away from the other addresses.
func (s *SharedPacer) Acquire(ctx context.Context, a netip.Addr) error {
	h := s.hostSem(a)
	select {
	case h.ch <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case s.open <- struct{}{}:
		return nil
	case <-ctx.Done():
		<-h.ch
		return ctx.Err()
	}
}

// Release gives back an open connection booked with Acquire, in the reverse
// order of Acquire: the collector-wide slot first, then the per-host slot.
func (s *SharedPacer) Release(a netip.Addr) {
	h := s.hostSem(a)
	<-s.open
	<-h.ch
}

func (s *SharedPacer) hostSem(a netip.Addr) *hostSem {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.perHost[a]
	if h == nil {
		h = &hostSem{ch: make(chan struct{}, maxPerHost)}
		s.perHost[a] = h
	}
	return h
}
