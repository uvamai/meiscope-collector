package vault

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
)

// The limit on sign-ins. A HashiCorp Vault or OpenBao with standard settings
// locks the role, for everybody, after 5 refused sign-ins without a pause of
// 15 minutes; tried on both.
const (
	// retryFirst and retryEvery: after a refused sign-in with the same
	// secret id and setup, one more try after a minute, then one every 20
	// minutes, which is longer than the vault's 15.
	retryFirst = time.Minute
	retryEvery = 20 * time.Minute
	// capRefusals refusals in a row with less than capGap between them, for
	// everything on this host, changed values included; then the next try
	// comes capGap after the last one.
	capRefusals = 3
	capGap      = 16 * time.Minute
	// healthEvery is the pause between two health checks after a sign-in
	// that was answered with 500 or 503.
	healthEvery = 15 * time.Second
	// countLockWait: a sign-in takes 20 s at most.
	countLockWait = 30 * time.Second
	// memoryWait is the pause of a service that counts in memory.
	memoryWait = 20 * time.Minute
)

// marks recognise the same secret id and the same setup, without holding them.
type marks struct{ value, setup [32]byte }

// outcome is how a sign-in ended.
type outcome int

const (
	refused   outcome = iota // 400, a lost answer, 429, a redirect, an unknown answer
	succeeded                // a token, and nothing else
	forbidden                // 403
	server                   // 500 or 503: a ready health check may bring the next try forward
)

// limiter keeps the rules on sign-ins for one process: the count is in the
// count file, so that it holds for all processes on the host and over
// restarts. Every try is counted before it is sent.
type limiter struct {
	mu      sync.Mutex // one sign-in at a time in this process
	store   countStore
	clock   bootClock
	service bool
	// note tells the service log what happened to the count file.
	note func(string)
	// early: two ready health answers, healthEvery apart, since the last
	// refusal answered with 500 or 503.
	early atomic.Bool

	// mem is not nil while the service counts in memory, because the count
	// file cannot be used.
	mem *memoryCount
}

type memoryCount struct {
	since   moment // when the file was found unusable
	last    moment // the last try from memory
	tried   bool
	refused bool // the last try from memory was not a success
	reason  error
}

// waitError says when the next sign-in may be tried. Nothing was sent.
type waitError struct {
	why  string
	next time.Time
}

func (e *waitError) Error() string {
	return fmt.Sprintf("%s; next sign-in at %s", e.why, e.next.Local().Format("15:04"))
}

// ErrSignInWait is the class of every error that only says "not yet".
var ErrSignInWait = errors.New("sign-in not tried now")

func (e *waitError) Is(target error) bool { return target == ErrSignInWait }

// unusableError is a count file that cannot be used.
type unusableError struct {
	where string
	err   error
}

func (e *unusableError) Error() string {
	return fmt.Sprintf("cannot use %s (%s)", e.where, describeCountError(e.err))
}

func (e *unusableError) Unwrap() error { return e.err }

// describeCountError is the reason, without anything from inside the file.
func describeCountError(err error) string {
	switch {
	case errors.Is(err, fsutil.ErrUnsupported):
		return "written by a newer version of the collector"
	case errors.Is(err, errWrongOwner):
		return errWrongOwner.Error()
	case errors.Is(err, syscall.EROFS):
		return "it cannot be written: the file system is read-only"
	case fsutil.IsDiskFull(err):
		return "the disk is full"
	case errors.Is(err, fs.ErrPermission):
		return "no permission"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return "no answer in time"
	}
	return err.Error()
}

// attempt is one sign-in that the limiter allowed. The limiter stays taken
// until finish.
type attempt struct {
	l      *limiter
	mk     marks
	st     signInState
	unlock func() // nil in memory
	mem    bool
	sent   bool
	err    error // of counting
}

// begin returns an attempt, or an error that says why no sign-in may be sent
// now. An error of the count file is an unusableError for a command; the
// service counts in memory instead.
func (l *limiter) begin(ctx context.Context, mk marks) (*attempt, error) {
	l.mu.Lock()
	a, err := l.begin1(ctx, mk)
	if err != nil {
		l.mu.Unlock()
		return nil, err
	}
	return a, nil
}

func (l *limiter) begin1(ctx context.Context, mk marks) (*attempt, error) {
	now := l.clock.now()
	unlock, st, err := l.open(ctx, now)
	if errors.Is(err, ErrSignInWait) {
		if l.mem != nil {
			l.back("")
		}
		return nil, err
	}
	if err != nil {
		u := &unusableError{where: l.store.where(), err: err}
		if !l.service {
			return nil, fmt.Errorf("%w: nothing was tried. Run the command with the rights of the collector's service or of an administrator; if this stays, free disk space or delete the file", u)
		}
		return l.fromMemory(now, u)
	}
	if l.mem != nil {
		// Back to the file. If the last try from memory was refused, the
		// vault may count it: write it down, as the worst case.
		if l.mem.refused && l.mem.tried {
			st = l.atMost(now, st)
			if err := l.store.save(st); err != nil {
				unlock()
				return l.fromMemory(now, &unusableError{where: l.store.where(), err: err})
			}
		}
		l.back("the count of sign-ins is kept in " + l.store.where() + " again")
	}
	if w := st.wait(mk, l.early.Load(), now); w > 0 {
		unlock()
		return nil, &waitError{why: st.why(), next: now.wall.Add(w)}
	}
	return &attempt{l: l, mk: mk, st: st, unlock: unlock}, nil
}

// open locks the count file and reads it. A missing file is made; a damaged
// one, or one of the wrong owner that a command finds, is repaired with
// capRefusals refusals "just now", which is one wait of capGap for everybody.
func (l *limiter) open(ctx context.Context, now moment) (func(), signInState, error) {
	unlock, err := l.store.lock(ctx)
	if err != nil {
		return nil, signInState{}, err
	}
	st, err := l.store.load()
	repaired := ""
	switch {
	case errors.Is(err, fs.ErrNotExist):
		st, err = signInState{}, l.store.save(signInState{})
	case errors.Is(err, errCountDamaged):
		st = l.atMost(now, signInState{})
		err = l.store.save(st)
		repaired = CountFile + " was damaged and has been repaired"
	}
	if errors.Is(err, errWrongOwner) && !l.service {
		// A root command finds it: it is given back to the service, and
		// the service may have counted in memory meanwhile.
		st = l.atMost(now, signInState{})
		if err = l.store.takeBack(); err == nil {
			err = l.store.save(st)
		}
		repaired = CountFile + " now belongs to the service"
	}
	if err != nil {
		unlock()
		return nil, signInState{}, err
	}
	if repaired != "" {
		unlock()
		l.say(repaired)
		return nil, signInState{}, &waitError{why: repaired, next: now.wall.Add(capGap)}
	}
	if _, ok := st.Last.since(now); !ok && st.Refusals > 0 {
		// The machine started again, or its time since start went back:
		// the last refusal counts as just now, once.
		st.Last = now
		if err := l.store.save(st); err != nil {
			unlock()
			return nil, signInState{}, err
		}
		l.say("the machine was started again since the last refused sign-in, which now counts as just now")
	}
	return unlock, st, nil
}

// atMost is st as the worst case that a count can hide: capRefusals refusals,
// just now.
func (l *limiter) atMost(now moment, st signInState) signInState {
	st.Refusals, st.Last, st.Forbidden, st.Server = capRefusals, now, false, false
	return st
}

func (l *limiter) say(s string) {
	if l.note != nil {
		l.note(s)
	}
}

func (l *limiter) back(s string) {
	l.mem = nil
	if s != "" {
		l.say(s)
	}
}

// fromMemory is the service's way when the count file cannot be used: the
// first try memoryWait after the file was found unusable, then at most one
// every memoryWait until one succeeds.
func (l *limiter) fromMemory(now moment, u *unusableError) (*attempt, error) {
	if l.mem == nil {
		l.mem = &memoryCount{since: now, reason: u}
		l.say(fmt.Sprintf("%s: sign-in is slowed down to once in 20 minutes. Run \"sudo meiscope-collector credential check\"; if this stays, free disk space or delete the file", u))
	}
	m := l.mem
	m.reason = u
	from := m.since
	if m.tried {
		if !m.refused {
			return &attempt{l: l, mem: true}, nil
		}
		from = m.last
	}
	gone, ok := from.since(now)
	if !ok {
		gone = 0
	}
	if gone < memoryWait {
		return nil, &waitError{why: u.Error() + ": sign-in is slowed down to once in 20 minutes", next: now.wall.Add(memoryWait - gone)}
	}
	return &attempt{l: l, mem: true}, nil
}

// counting reports whether the service counts in memory, and why.
func (l *limiter) counting() (memory bool, why error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.mem == nil {
		return false, nil
	}
	return true, l.mem.reason
}

// count is called when the connection is there, before the sign-in is sent:
// it writes the try down as refused and syncs. With an error nothing may be
// sent.
func (a *attempt) count() error {
	now := a.l.clock.now()
	a.l.early.Store(false)
	if a.mem {
		m := a.l.mem
		m.tried, m.refused, m.last = true, true, now
		a.sent = true
		return nil
	}
	a.st = a.st.record(now, a.mk)
	if err := a.l.store.save(a.st); err != nil {
		a.err = &unusableError{where: a.l.store.where(), err: err}
		return a.err
	}
	a.sent = true
	return nil
}

// finish ends the attempt. Only a clear success sets the count to zero.
func (a *attempt) finish(o outcome) {
	defer a.l.mu.Unlock()
	if a.unlock != nil {
		defer a.unlock()
	}
	if !a.sent {
		return
	}
	if a.mem {
		a.l.mem.refused = o != succeeded
		return
	}
	switch o {
	case succeeded:
		a.st = signInState{}
	case forbidden:
		a.st.Forbidden = true
	case server:
		a.st.Server = true
	default:
		return
	}
	if err := a.l.store.save(a.st); err != nil {
		// The try stays counted as refused: the safe side.
		a.l.say(fmt.Sprintf("the result of a sign-in could not be written to %s (%s)", a.l.store.where(), describeCountError(err)))
	}
}

// record is s after one more refusal at now.
func (s signInState) record(now moment, mk marks) signInState {
	gone, ok := s.Last.since(now)
	if s.Refusals == 0 || !ok || gone >= capGap {
		s.Refusals = 1
	} else {
		s.Refusals++
	}
	if s.Series == 0 || s.ValueMark != mk.value || s.SetupMark != mk.setup {
		s.Series = 1
	} else {
		s.Series++
	}
	s.Forbidden, s.Server = false, false
	s.Last, s.ValueMark, s.SetupMark = now, mk.value, mk.setup
	return s
}

// wait is how long the next sign-in with mk must still wait.
func (s signInState) wait(mk marks, early bool, now moment) time.Duration {
	if s.Refusals == 0 {
		return 0
	}
	same := s.ValueMark == mk.value && s.SetupMark == mk.setup
	var need time.Duration
	switch {
	case !same: // a changed secret id or setup: one try at once, within the cap
	case s.Forbidden:
		need = retryEvery
	case s.Server && early: // the health check can only bring it forward
	case s.Series <= 1:
		need = retryFirst
	default:
		need = retryEvery
	}
	if s.Refusals >= capRefusals && (!same || !s.Forbidden) {
		need = capGap
	}
	gone, ok := s.Last.since(now)
	if !ok {
		gone = 0
	}
	return need - gone
}

func (s signInState) why() string {
	switch {
	case s.Refusals >= capRefusals:
		return fmt.Sprintf("%d sign-ins in a row were refused or got no answer, and the vault locks the role at 5", s.Refusals)
	case s.Forbidden:
		return "the last sign-in was refused: the role may be locked for up to 15 minutes, or auth_mount or namespace is wrong"
	case s.Server:
		return "at the last sign-in the vault was sealed, in maintenance or overloaded"
	}
	return "the last sign-in was refused or got no answer: secret id wrong, expired or destroyed, or this address is not allowed"
}
