// Package scanstate keeps the collector's two stops and the core's scan-state
// numbers: the local stop set with POST /pause, and the portal stop and the
// search's continue number from GET /scan-state. Both stops are written to
// pause.json in the state directory before a stop is confirmed and read back
// before the first connection, so a restart never forgets a stop.
//
// The number rules are those of the contract (GET /scan-state):
//  1. paused true is always obeyed;
//  2. a number N is stored only when K < N <= K+1000;
//  3. paused false ends a stop only with such an N;
//  4. search_continue follows the same rules, by itself;
//  5. with no stored K the first answer is taken as it is, except the largest
//     number, which is obeyed and not stored; a first search_continue lets no
//     search go on by itself;
//  6. without a valid answer the last state is kept.
//
// A search piece needs more (Gate.MaySearch): a valid answer of its own, asked
// just before the piece and while it runs. A 503, a missing answer or one that
// cannot be read is a stop for searches.
package scanstate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// FileName is the name of the stop file in the state directory.
const FileName = "pause.json"

// MaxFile is the largest pause.json read; the file this collector writes is
// a few hundred bytes. A larger file, a link or anything but a plain file is
// damaged: a local stop until a person resumes.
const MaxFile = 64 << 10

// MaxStep is how far above the stored number a new number may be.
const MaxStep = 1000

// Step applies one answer to the portal stop. known is the stored number (nil:
// none), stopped whether the portal stop holds now. It returns the number to
// store and whether the stop holds after the answer.
func Step(known *uint64, stopped, paused bool, n uint64) (*uint64, bool) {
	if known == nil {
		if n == submit.MaxStateNumber {
			return nil, paused // obeyed, not stored: no number could follow it
		}
		return &n, paused
	}
	next := valid(*known, n)
	if paused {
		if next {
			return &n, true
		}
		return known, true
	}
	if next {
		return &n, false
	}
	return known, stopped
}

// StepSearch applies one search_continue to a search that may have stopped
// itself. It returns the number to store, whether the search stays stopped,
// and whether this answer is a continue (a stopped search may go on).
func StepSearch(known *uint64, stopped bool, n uint64) (*uint64, bool, bool) {
	if known == nil {
		if n == submit.MaxStateNumber {
			return nil, stopped, false
		}
		return &n, stopped, false // a first number lets no search go on by itself
	}
	if valid(*known, n) {
		return &n, false, stopped
	}
	return known, stopped, false
}

func valid(k, n uint64) bool { return n > k && n-k <= MaxStep }

// file is the content of pause.json.
type file struct {
	Version      int     `json:"version"`
	LocalPaused  bool    `json:"local_paused"`
	PortalPaused bool    `json:"portal_paused"`
	Known        *uint64 `json:"known,omitempty"`
	SearchKnown  *uint64 `json:"search_known,omitempty"`
}

const fileVersion = 1

// LocalStop is the content of a pause.json with the local stop and nothing
// of the core: for a collector enrolled again under another id, whose core
// numbers the old ones must not hold back, while a person's stop holds on.
func LocalStop() []byte {
	b, _ := json.Marshal(file{Version: fileVersion, LocalPaused: true})
	return append(b, '\n')
}

// Gate holds both stops. Its methods are safe for concurrent use.
type Gate struct {
	path string
	now  func() time.Time
	// write is fsutil.WriteFileAtomic; a seam for tests.
	write func(string, []byte) error

	mu          sync.Mutex
	f           file
	damaged     bool      // pause.json could not be read: paused until a person resumes
	dirErr      error     // the state directory was refused: not private
	answered    bool      // a valid answer came since start
	lastValid   time.Time // when the last valid answer came
	lastFailed  bool      // the last ask had no valid answer
	searchCont  bool      // a continue for a stopped search is waiting to be taken
	onChange    func(paused bool)
	lastApplied bool // the pause state last given to onChange
}

// ErrNotSaved is returned when a stop holds but could not be written.
var ErrNotSaved = errors.New("scan state: stopped, but the stop could not be saved")

// Open reads pause.json from dir. No file is no stop. A file that cannot be
// read or understood is a local stop: nothing scans until a person resumes.
// onChange, when not nil, is told the combined pause state at once and on
// every change.
func Open(dir string, now func() time.Time, onChange func(paused bool)) *Gate {
	g := &Gate{now: now, write: fsutil.WriteFileAtomic, onChange: onChange}
	if dir != "" {
		g.path = filepath.Join(dir, FileName)
		if err := fsutil.CheckPrivateDir(dir); errors.Is(err, fsutil.ErrDirNotPrivate) {
			// Somebody else could change the stop: the directory is not used
			// at all, and probing stays paused until a person resumes.
			g.dirErr, g.path, g.damaged = err, "", true
		}
	}
	if now == nil {
		g.now = time.Now
	}
	if g.path != "" {
		b, err := fsutil.ReadFileCapped(g.path, MaxFile)
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			g.damaged = true
		default:
			var f file
			if json.Unmarshal(b, &f) != nil || f.Version != fileVersion || badNumber(f.Known) || badNumber(f.SearchKnown) {
				g.damaged = true
			} else {
				g.f = f
			}
		}
	}
	if g.damaged {
		g.f.LocalPaused = true
	}
	g.mu.Lock()
	g.notifyLocked(true)
	g.mu.Unlock()
	return g
}

func badNumber(n *uint64) bool { return n != nil && *n > submit.MaxStateNumber }

// DirRefused returns why the state directory was refused (it is not private
// to the collector's user), or nil. A refused directory is also Damaged.
func (g *Gate) DirRefused() error { return g.dirErr }

// Damaged reports that pause.json could not be read at start.
func (g *Gate) Damaged() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.damaged
}

// Paused reports whether either stop holds.
func (g *Gate) Paused() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.pausedLocked()
}

func (g *Gate) pausedLocked() bool { return g.f.LocalPaused || g.f.PortalPaused }

// LocalPaused and PortalPaused report each stop by itself.
func (g *Gate) LocalPaused() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.f.LocalPaused
}

// PortalPaused reports whether the portal stop holds.
func (g *Gate) PortalPaused() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.f.PortalPaused
}

// Known returns the numbers to send: 0 for none.
func (g *Gate) Known() (known, searchKnown uint64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.f.Known != nil {
		known = *g.f.Known
	}
	if g.f.SearchKnown != nil {
		searchKnown = *g.f.SearchKnown
	}
	return known, searchKnown
}

// PauseLocal is POST /pause: stop first (stop is called before anything is
// written), then write. A failed write leaves the stop in force and returns
// ErrNotSaved.
func (g *Gate) PauseLocal(stop func()) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.f.LocalPaused = true
	if stop != nil {
		stop()
	}
	g.notifyLocked(false)
	if err := g.saveLocked(); err != nil {
		return fmt.Errorf("%w: %w", ErrNotSaved, err)
	}
	return nil
}

// ResumeLocal is POST /resume: write first; only when the write succeeded does
// the local stop end. A failed write keeps the collector paused. A portal stop,
// if any, still holds.
func (g *Gate) ResumeLocal() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	next := g.f
	next.LocalPaused = false
	if err := g.saveFileLocked(next); err != nil {
		return err
	}
	g.f = next
	g.damaged = false
	g.notifyLocked(false)
	return nil
}

// Apply takes one valid answer of the core. It returns whether a stopped
// search may go on (a continue). A change of a stop or a number is written;
// a write failure is returned, and the new state holds in memory all the
// same (a portal stop is obeyed whether or not it was saved).
func (g *Gate) Apply(s submit.ScanState) (searchContinue bool, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	before := g.f
	g.f.Known, g.f.PortalPaused = Step(g.f.Known, g.f.PortalPaused, s.Paused, s.Number)
	var cont bool
	g.f.SearchKnown, _, cont = StepSearch(g.f.SearchKnown, true, s.SearchContinue)
	g.answered = true
	g.lastFailed = false
	g.lastValid = g.now()
	if cont {
		g.searchCont = true
	}
	g.notifyLocked(false)
	if changed(before, g.f) {
		err = g.saveLocked()
	}
	return cont, err
}

// NoAnswer records that the last ask had no valid answer (no connection, a
// 5xx such as 503 not_in_use, or an answer that is not valid). Ordinary scans
// keep the last state; a search stops.
func (g *Gate) NoAnswer() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.lastFailed = true
}

// TakeSearchContinue reports, once, that a continue for a stopped search came.
func (g *Gate) TakeSearchContinue() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	c := g.searchCont
	g.searchCont = false
	return c
}

// MaySearch reports whether a search piece may start or go on now: neither
// stop holds, and the last ask had a valid answer no older than fresh.
func (g *Gate) MaySearch(fresh time.Duration) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.pausedLocked() || !g.answered || g.lastFailed {
		return false
	}
	age := g.now().Sub(g.lastValid)
	return age >= 0 && age <= fresh
}

// Answered reports whether a valid answer came since start.
func (g *Gate) Answered() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.answered
}

func changed(a, b file) bool {
	eq := func(x, y *uint64) bool { return (x == nil) == (y == nil) && (x == nil || *x == *y) }
	return a.LocalPaused != b.LocalPaused || a.PortalPaused != b.PortalPaused || !eq(a.Known, b.Known) || !eq(a.SearchKnown, b.SearchKnown)
}

func (g *Gate) saveLocked() error { return g.saveFileLocked(g.f) }

func (g *Gate) saveFileLocked(f file) error {
	if g.path == "" {
		return nil // no state directory: the stops live in memory only
	}
	f.Version = fileVersion
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return g.write(g.path, append(b, '\n'))
}

func (g *Gate) notifyLocked(force bool) {
	p := g.pausedLocked()
	if g.onChange != nil && (force || p != g.lastApplied) {
		g.onChange(p)
	}
	g.lastApplied = p
}
