package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/search"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// searchFile is the search's position file in the state directory.
const searchFile = "search.json"

// searchPieceMaxBytes bounds the results one piece keeps in memory before they
// are sent (M-R3): when the kept results reach it, the piece takes no new
// contact, the contacts already open finish and are kept, and the search goes
// on in the next piece from the saved position. Nothing is left out.
const searchPieceMaxBytes = 32 << 20

// searchGap is how long the schedule waits between two pieces of a search, so
// that ordinary scans that are due run first, and how soon it looks again when
// a piece could not start.
const searchGap = time.Minute

// searchState is what the schedule remembers about the search between pieces.
type searchState struct {
	path string // <state>/search.json; empty: no search runs
	// off: MEISCOPE_NETWORK_SEARCH is not true, so no search order runs on
	// this collector whatever the core sends (the switch is off by default).
	off bool
	// hashed reports whether this collector hashes host names now (its own
	// mode, not the core's word). nil or an unknown mode counts as hashed:
	// the smallest-block rule and one number per list then apply.
	hashed func() bool
	// maxKept is the byte limit of one piece's results; 0 means
	// searchPieceMaxBytes. Tests set it.
	maxKept int
	order   string // the order the position file belongs to
	last    search.Report
	lastAt  time.Time
	stopped bool // the search stopped itself until a person continues it
	told    map[string]bool
	// pending are results of contacts already made that the core has not
	// taken yet. They are offered again before anything else of the search,
	// and no new piece starts while any wait, so a failed send never leads
	// to a second contact (each place is contacted once).
	pending []submit.Observation
	// ownAddrs lists the collector's own addresses, never contacted by a
	// search; nil means ownAddresses with the process environment. Tests set it.
	ownAddrs func() ([]netip.Addr, error)
	// piece runs one piece; nil means the guarded runner's Run. Tests set it.
	piece func(ctx context.Context, r *search.Runner, st search.State, emit func(submit.Observation) error) (search.State, search.Report, error)
}

// deliverPending offers the waiting search results to the core and reports
// whether none are left. It sends nothing while probing is stopped.
func (s *probeSchedule) deliverPending(ctx context.Context, sc *scope.Scope) bool {
	s.mu.Lock()
	waiting := s.search.pending
	s.mu.Unlock()
	if len(waiting) == 0 {
		return true
	}
	if s.isStopped() {
		return false
	}
	subCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	err := s.submit(subCtx, waiting)
	cancel()
	if err != nil {
		s.log.ErrorContext(ctx, "search results not submitted; they are kept and offered again", "scope", sc.ID, "count", len(waiting), "error", err)
		return false
	}
	s.mu.Lock()
	s.search.pending = nil
	s.mu.Unlock()
	return true
}

// keepSearch lets the schedule run search orders, with the position in dir,
// when on (MEISCOPE_NETWORK_SEARCH=true). Only an enrolled collector runs
// searches: it alone has a scan state.
func (s *probeSchedule) keepSearch(dir string, on bool) {
	if !on {
		s.search.off = true
		return
	}
	if err := fsutil.CheckPrivateDir(dir); errors.Is(err, fsutil.ErrDirNotPrivate) {
		// Somebody else could change the position: no search runs. The
		// stop's own check logs the reason.
		return
	}
	s.search.path = filepath.Join(dir, searchFile)
	if st, err := search.Load(s.search.path); err == nil {
		s.search.order = st.OrderID
		s.search.stopped = st.Stopped
	}
}

// pickSearches removes from runnable every search order but the one the
// collector runs (one search per collector), and every search order when this
// collector cannot run searches. Each refusal is logged once per order.
func (s *probeSchedule) pickSearches(ctx context.Context, runnable []*scope.Scope) []*scope.Scope {
	var searches []*scope.Scope
	out := runnable[:0:0]
	for _, sc := range runnable {
		if sc.Search != nil {
			searches = append(searches, sc)
		} else {
			out = append(out, sc)
		}
	}
	if len(searches) == 0 {
		return out
	}
	s.mu.Lock()
	running := s.search.order
	can := s.search.path != "" && s.scanState != nil
	off := s.search.off
	s.mu.Unlock()
	keep := scope.KeepSearch(running, searches)
	for _, sc := range searches {
		switch {
		case off:
			s.tellOnce(ctx, sc, "search order not run: network search is off on this collector ("+envNetworkSearch+")")
		case sc == keep && sc.CheckHashedSearch(s.isHashed()) != nil:
			s.tellOnce(ctx, sc, "search order not run: "+sc.CheckHashedSearch(true).Error())
		case !can:
			s.tellOnce(ctx, sc, "search order not run: only an enrolled collector with a state directory runs searches")
		case sc != keep:
			s.tellOnce(ctx, sc, "search order not run: one search runs per collector")
		default:
			out = append(out, sc)
		}
	}
	return out
}

// isHashed is the collector's own mode for a search: hashed unless it is known
// that host names are sent as they are.
func (s *probeSchedule) isHashed() bool {
	s.mu.Lock()
	hashed := s.search.hashed
	s.mu.Unlock()
	return hashed == nil || hashed()
}

func (s *probeSchedule) tellOnce(ctx context.Context, sc *scope.Scope, msg string) {
	s.mu.Lock()
	if s.search.told == nil {
		s.search.told = map[string]bool{}
	}
	key := sc.ID + "\x00" + msg
	first := !s.search.told[key]
	s.search.told[key] = true
	s.mu.Unlock()
	if first {
		s.log.WarnContext(ctx, "search order held", "reason", msg, "scope", sc.ID, "version", sc.Version)
	}
}

// runSearch runs one piece of the search order sc. A piece starts only with a
// fresh valid scan-state answer of its own and goes on only while the answers
// keep coming (S7). The results go to the core first; the position is saved
// after them.
func (s *probeSchedule) runSearch(ctx context.Context, sc *scope.Scope, started time.Time) {
	next := started.Add(searchGap)
	defer func() {
		s.mu.Lock()
		if ctx.Err() == nil {
			s.next[sc.ID] = next
		}
		s.mu.Unlock()
	}()
	// Results of earlier contacts go first; no new contact while any wait.
	if !s.deliverPending(ctx, sc) {
		return
	}
	s.askScanState(ctx)
	if !s.gate.MaySearch(searchFresh) {
		s.tellOnce(ctx, sc, "search piece not started: no current scan state from the core")
		return
	}
	ranges, exclusions, ports, err := sc.SearchPlan()
	if err != nil {
		s.log.ErrorContext(ctx, "search order not run", "scope", sc.ID, "error", err)
		next = started.Add(time.Duration(sc.RescanIntervalSeconds) * time.Second)
		return
	}
	addrs := search.Addresses(ranges, exclusions)
	loaded, loadErr := search.Load(s.search.path)
	if loadErr != nil && !errors.Is(loadErr, search.ErrMissing) {
		s.log.ErrorContext(ctx, "the search position cannot be read; the search stays stopped until a person continues it", "error", loadErr)
	}
	st, err := search.Start(loaded, loadErr, ranges, ports, addrs, s.clk.Now(), sc.ID)
	switch {
	case errors.Is(err, search.ErrIntervalNotPassed):
		next = loaded.LastStart.Add(search.MinInterval)
		return
	case err != nil:
		s.log.WarnContext(ctx, "search order not run", "scope", sc.ID, "error", err)
		return
	}
	if s.gate.TakeSearchContinue() && st.Stopped {
		search.Continue(&st)
		s.log.InfoContext(ctx, "search continued from the portal", "scope", sc.ID)
	}
	if st.Stopped {
		s.mu.Lock()
		s.search.stopped = true
		s.mu.Unlock()
		if errors.Is(loadErr, search.ErrDamaged) {
			if err := st.Save(s.search.path); err != nil {
				s.log.ErrorContext(ctx, "the search position could not be saved", "error", err)
			}
		}
		s.tellOnce(ctx, sc, "search stopped until a person continues it in the portal")
		return
	}
	// The saved position keeps the address set the search started with, so
	// its random order stays the same. Everything the current order no longer
	// holds (a new deny entry, a narrowed range, a dropped port, or anything a
	// damaged file named) is taken out before any contact.
	skipAddrs, skipPorts := notInOrder(st, addrs, ports)
	// The collector never searches itself: its own addresses are taken out.
	// The collector's own addresses come from the settings read at the start
	// (runProbe); a schedule built without them knows none.
	var mine []netip.Addr
	if s.search.ownAddrs != nil {
		mine, err = s.search.ownAddrs()
	}
	if err != nil {
		s.log.ErrorContext(ctx, "search piece not started: the collector's own addresses cannot be read", "scope", sc.ID, "error", err)
		return
	}
	for _, a := range mine {
		skipAddrs[a] = true
	}
	d := s.run.SearchDialer(time.Duration(sc.Policy.ConnectTimeoutSeconds) * time.Second)
	// A hashing collector leaves out every /24 its own settings bring to 1
	// to 13 addresses: none of them is contacted (ScopeSearch rule 5).
	leftOut := sc.LeftOutBlocks(d.Refusal, s.isHashed())
	out := make(map[netip.Prefix]bool, len(leftOut))
	for _, b := range leftOut {
		out[b] = true
	}
	for _, a := range st.Addresses {
		if b, err := a.Prefix(24); err == nil && out[b] {
			skipAddrs[a] = true
		}
	}
	var mu sync.Mutex
	var obs []submit.Observation
	var kept int
	var full atomic.Bool
	limit := s.search.maxKept
	if limit <= 0 {
		limit = searchPieceMaxBytes
	}
	keep := func(o submit.Observation) error {
		mu.Lock()
		defer mu.Unlock()
		obs = append(obs, o)
		kept += observationBytes(o)
		if kept >= limit {
			full.Store(true)
		}
		return nil
	}
	r, err := search.NewGuarded(search.Options{
		Clock:        s.clk,
		Pacing:       d.Pacer(),
		Policy:       sc.Policy,
		MaxPerSecond: sc.Search.MaxPerSecond,
		Emit:         keep,
		Logger:       s.log,
		NotAfter:     sc.NotAfter,
		SkipAddrs:    skipAddrs,
		SkipPorts:    skipPorts,
		LeftOut:      leftOut,
		// The endpoints earlier searches found seed the health check; the
		// runner asks at most MaxPool of them, spread over the blocks, and only
		// those the current order still allows.
		HealthCandidates: st.Endpoints,
		Save:             func(st search.State) error { return st.Save(s.search.path) },
		// A piece whose kept results reached the limit ends like a pause.
		Paused: func() bool { return full.Load() || !s.gate.MaySearch(searchFresh) },
	}, d, st.Secret, st.Addresses, st.Ports)
	if err != nil {
		s.log.ErrorContext(ctx, "search not run", "error", err)
		return
	}
	piece := s.search.piece
	if piece == nil {
		piece = func(ctx context.Context, r *search.Runner, st search.State, _ func(submit.Observation) error) (search.State, search.Report, error) {
			return r.Run(ctx, st)
		}
	}
	st, rep, err := piece(ctx, r, st, keep)
	if err != nil && ctx.Err() == nil {
		s.log.ErrorContext(ctx, "search piece ended", "scope", sc.ID, "error", err)
	}
	if full.Load() {
		mu.Lock()
		n, b := len(obs), kept
		mu.Unlock()
		s.log.InfoContext(ctx, "search piece ended at its result limit; the search goes on in the next piece", "scope", sc.ID, "results", n, "bytes", b)
	}
	// The results first, then the position. A place is never contacted
	// again, so results the core did not take are kept and offered again
	// (deliverPending) instead of being lost; the position still moves on.
	mu.Lock()
	found := obs
	mu.Unlock()
	if len(found) > 0 {
		s.mu.Lock()
		s.search.pending = append(s.search.pending, found...)
		s.mu.Unlock()
		s.deliverPending(ctx, sc)
	}
	// A search that has just ended keeps its report under the order it ran
	// for, so the health report still shows it while the next one runs.
	if in, ierr := search.ReportInputFrom(sc, s.isHashed()); ierr == nil {
		in.Refusal, in.Own, in.Now, in.LeftOut = d.Refusal, mine, s.clk.Now(), leftOut
		st.KeepFinished(in)
	}
	if serr := st.Save(s.search.path); serr != nil {
		s.log.ErrorContext(ctx, "the search position could not be saved", "error", serr)
	}
	s.mu.Lock()
	s.search.order, s.search.last, s.search.lastAt, s.search.stopped = st.OrderID, rep, s.clk.Now(), st.Stopped
	s.mu.Unlock()
	if rep.Text != "" {
		s.log.WarnContext(ctx, "search piece note", "note", rep.Text, "scope", sc.ID)
	}
	if st.Secret == [32]byte{} {
		// Finished: the next search may start a day after this one started,
		// or after the order's own interval if that is longer.
		next = st.LastStart.Add(max(search.MinInterval, time.Duration(sc.RescanIntervalSeconds)*time.Second))
	}
}

// notInOrder returns the saved search's addresses and ports that the current
// order does not hold.
func notInOrder(st search.State, addrs []netip.Addr, ports []int) (map[netip.Addr]bool, map[int]bool) {
	cur := make(map[netip.Addr]bool, len(addrs))
	for _, a := range addrs {
		cur[a] = true
	}
	skipAddrs := map[netip.Addr]bool{}
	for _, a := range st.Addresses {
		if !cur[a] {
			skipAddrs[a] = true
		}
	}
	skipPorts := map[int]bool{}
	for _, p := range st.Ports {
		if !slices.Contains(ports, p) {
			skipPorts[p] = true
		}
	}
	return skipAddrs, skipPorts
}

// envOwnAddresses lists further addresses of this collector (comma
// separated), for addresses its interfaces do not show, such as one behind
// NAT. A search never contacts them.
const envOwnAddresses = "MEISCOPE_OWN_ADDRESSES"

// ownAddresses returns the collector's interface addresses and those listed
// in MEISCOPE_OWN_ADDRESSES. An entry that is not an address is an error, so
// no piece starts rather than one that might contact the collector itself.
func ownAddresses(getenv func(string) string) ([]netip.Addr, error) {
	var out []netip.Addr
	ifs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("interface addresses: %w", err)
	}
	for _, ia := range ifs {
		if p, perr := netip.ParsePrefix(ia.String()); perr == nil {
			out = append(out, p.Addr().Unmap())
		}
	}
	for _, f := range strings.Split(getenv(envOwnAddresses), ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		a, perr := netip.ParseAddr(f)
		if perr != nil {
			return nil, fmt.Errorf("%s: %q is not an address", envOwnAddresses, f)
		}
		out = append(out, a.Unmap())
	}
	return out, nil
}

// envNetworkSearch switches range search on for this collector. Off unless it
// is true: an order with a search from the core is then held, not run.
const envNetworkSearch = "MEISCOPE_NETWORK_SEARCH"

// networkSearch reads envNetworkSearch: empty is off, and only the words true
// and false are taken (Sentinel C-R2: the same two words as the core's
// setting documents; 1, yes or on stop the start, so no word is read two ways).
func networkSearch(getenv func(string) string) (bool, error) {
	switch v := strings.TrimSpace(getenv(envNetworkSearch)); v {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	default:
		return false, fmt.Errorf("%s: want true or false, got %q", envNetworkSearch, v)
	}
}

// observationBytes is what one result weighs in memory, as it is sent; a
// result that cannot be encoded counts as a whole piece, so it ends the piece.
func observationBytes(o submit.Observation) int {
	b, err := json.Marshal(o)
	if err != nil {
		return searchPieceMaxBytes
	}
	return len(b)
}
