package vault

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
)

// Tests of the limit on sign-ins (design sections 3a and 12). Each test says
// its steps and the expected result; the test name is the evidence.

// fakeClock is a machine clock that the test moves.
type fakeClock struct{ m moment }

func (c *fakeClock) now() moment { return c.m }

func (c *fakeClock) add(d time.Duration) {
	c.m.up += d
	c.m.wall = c.m.wall.Add(d)
}

func (c *fakeClock) reboot() {
	c.m.boot[0]++
	c.m.up = time.Minute
	c.m.wall = c.m.wall.Add(time.Minute)
}

func newClock() *fakeClock {
	return &fakeClock{m: moment{boot: [16]byte{1}, up: time.Hour, wall: time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC)}}
}

var (
	markA = marks{value: [32]byte{1}, setup: [32]byte{1}}
	markB = marks{value: [32]byte{2}, setup: [32]byte{1}}
	markC = marks{value: [32]byte{3}, setup: [32]byte{1}}
	markD = marks{value: [32]byte{4}, setup: [32]byte{1}}
)

func newFileLimiter(t *testing.T, service bool) (*limiter, *fakeClock, string, *[]string) {
	t.Helper()
	dir := t.TempDir()
	c := newClock()
	var notes []string
	return &limiter{store: &fileStore{dir: dir}, clock: c, service: service, note: func(s string) { notes = append(notes, s) }}, c, dir, &notes
}

// try is one sign-in that ends with o; it fails the test if it was not allowed.
func try(t *testing.T, l *limiter, mk marks, o outcome) {
	t.Helper()
	a, err := l.begin(context.Background(), mk)
	if err != nil {
		t.Fatalf("sign-in not allowed: %v", err)
	}
	if err := a.count(); err != nil {
		t.Fatalf("count: %v", err)
	}
	a.finish(o)
}

// waitFor is the wait that begin reports, or 0 when a sign-in is allowed (the
// attempt is then given back without a try).
func waitFor(t *testing.T, l *limiter, mk marks) time.Duration {
	t.Helper()
	a, err := l.begin(context.Background(), mk)
	if err == nil {
		a.finish(refused) // not sent: nothing changes
		return 0
	}
	var w *waitError
	if !errors.As(err, &w) {
		t.Fatalf("not a wait: %v", err)
	}
	return w.next.Sub(l.clock.now().wall)
}

func readCount(t *testing.T, dir string) signInState {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, CountFile)) //nolint:gosec // a test directory
	if err != nil {
		t.Fatal(err)
	}
	s, err := decodeState(b)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Steps: encode a full state, decode it; change one byte, cut it short, give
// it a newer format, set an unknown flag. Expected: the same state back; the
// changed ones are damaged, the newer one is "unsupported".
func TestCountFileFormat(t *testing.T) {
	s := signInState{
		Refusals: 2, Series: 5, Forbidden: true, Server: true,
		Last:      moment{boot: [16]byte{9, 8}, up: 77 * time.Second, wall: time.Unix(1_800_000_000, 5)},
		ValueMark: [32]byte{1, 2}, SetupMark: [32]byte{3},
	}
	b := s.encode()
	if len(b) != countSize {
		t.Fatalf("size %d", len(b))
	}
	got, err := decodeState(b)
	if err != nil || got.Refusals != s.Refusals || got.Series != s.Series || !got.Forbidden || !got.Server ||
		got.Last.boot != s.Last.boot || got.Last.up != s.Last.up || !got.Last.wall.Equal(s.Last.wall) ||
		got.ValueMark != s.ValueMark || got.SetupMark != s.SetupMark {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	flip := append([]byte(nil), b...)
	flip[100] ^= 1
	if _, err := decodeState(flip); !errors.Is(err, errCountDamaged) {
		t.Errorf("changed byte: %v", err)
	}
	if _, err := decodeState(b[:300]); !errors.Is(err, errCountDamaged) {
		t.Errorf("short: %v", err)
	}
	newer := append(fsutil.Stamp(countText, countFormat+1), b[fsutil.StampSize:]...)
	if _, err := decodeState(newer); !errors.Is(err, fsutil.ErrUnsupported) {
		t.Errorf("newer: %v", err)
	}
	bad := signInState{Refusals: 1}.encode()
	bad[fsutil.StampSize+11] = 0x80 // an unknown flag, with a right checksum
	sumOver(bad)
	if _, err := decodeState(bad); !errors.Is(err, errCountDamaged) {
		t.Errorf("unknown flag: %v", err)
	}
}

func sumOver(b []byte) {
	sum := sha256.Sum256(b[:countSum])
	copy(b[countSum:], sum[:])
}

// Steps: refuse the same secret id again and again, each try as early as
// allowed. Expected: tries at 0, 1, 21, 41 minutes; 59 s after the first and
// 19 min 59 s after later ones nothing may be sent; 3 refusals never come
// within 16 minutes, so the vault's 5 are never reached.
func TestSameValueSchedule(t *testing.T) {
	l, c, dir, _ := newFileLimiter(t, true)
	try(t, l, markA, refused) // 0 min
	if w := waitFor(t, l, markA); w != retryFirst {
		t.Fatalf("after the first refusal: wait %v, want 1m", w)
	}
	c.add(59 * time.Second)
	if w := waitFor(t, l, markA); w != time.Second {
		t.Fatalf("at 59 s: wait %v", w)
	}
	c.add(time.Second)
	try(t, l, markA, refused) // 1 min
	for i, want := range []time.Duration{retryEvery, retryEvery, retryEvery} {
		if w := waitFor(t, l, markA); w != want {
			t.Fatalf("step %d: wait %v, want %v", i, w, want)
		}
		c.add(want - time.Second)
		if w := waitFor(t, l, markA); w != time.Second {
			t.Fatalf("step %d: one second early: wait %v", i, w)
		}
		c.add(time.Second)
		try(t, l, markA, refused) // 21, 41, 61 min
		if s := readCount(t, dir); s.Refusals >= capRefusals {
			t.Fatalf("step %d: %d refusals in a row", i, s.Refusals)
		}
	}
}

// Steps: refuse three different secret ids one after the other, then try a
// fourth. Expected: each changed value may be tried at once, but after 3
// refusals within 16 minutes even a new value waits 16 minutes from the last.
func TestCapHoldsForChangedValues(t *testing.T) {
	l, c, _, _ := newFileLimiter(t, true)
	try(t, l, markA, refused)
	c.add(time.Second)
	try(t, l, markB, refused)
	c.add(time.Second)
	try(t, l, markC, refused)
	c.add(5 * time.Minute)
	if w := waitFor(t, l, markD); w != capGap-5*time.Minute {
		t.Fatalf("after the cap: wait %v", w)
	}
	c.add(capGap - 5*time.Minute)
	if w := waitFor(t, l, markD); w != 0 {
		t.Fatalf("after 16 min: wait %v", w)
	}
}

// Steps: a 403, then the same value, then a changed value. Expected: the same
// value waits 20 minutes, a changed one may be tried at once; the reason names
// the lock of the role.
func TestForbiddenWaits20Minutes(t *testing.T) {
	l, _, _, _ := newFileLimiter(t, true)
	try(t, l, markA, forbidden)
	_, err := l.begin(context.Background(), markA)
	var w *waitError
	if !errors.As(err, &w) || w.next.Sub(l.clock.now().wall) != retryEvery || !strings.Contains(err.Error(), "locked") {
		t.Fatalf("403: %v", err)
	}
	if !errors.Is(err, ErrSignInWait) {
		t.Fatal("not ErrSignInWait")
	}
	if d := waitFor(t, l, markB); d != 0 {
		t.Fatalf("changed value after 403: wait %v", d)
	}
}

// Steps: a 503 sign-in; then two ready health answers. Expected: without them
// the next try waits a minute; with them it may come at once, within the cap.
func TestServerAnswerAndHealth(t *testing.T) {
	l, _, _, _ := newFileLimiter(t, true)
	try(t, l, markA, server)
	if w := waitFor(t, l, markA); w != retryFirst {
		t.Fatalf("503 without health: %v", w)
	}
	l.early.Store(true)
	if w := waitFor(t, l, markA); w != 0 {
		t.Fatalf("503 with health: %v", w)
	}
	// A try clears it again.
	try(t, l, markA, server)
	if l.early.Load() {
		t.Fatal("early stays after a try")
	}
}

// Steps: two refusals, then a success. Expected: the count is zero on disk and
// the next try is free.
func TestOnlySuccessResets(t *testing.T) {
	l, c, dir, _ := newFileLimiter(t, true)
	try(t, l, markA, refused)
	c.add(time.Minute)
	try(t, l, markA, refused)
	if s := readCount(t, dir); s.Refusals != 2 {
		t.Fatalf("refusals %d", s.Refusals)
	}
	c.add(retryEvery)
	try(t, l, markA, succeeded)
	if s := readCount(t, dir); s.Refusals != 0 || s.Series != 0 {
		t.Fatalf("after success %+v", s)
	}
	if w := waitFor(t, l, markA); w != 0 {
		t.Fatalf("wait %v", w)
	}
}

// Steps: count a try, read the file from outside before any answer; then end
// it without an answer (lost). Expected: the file holds the refusal before the
// answer, and a lost answer stays a refusal.
func TestCountedBeforeSendAndLostAnswer(t *testing.T) {
	l, _, dir, _ := newFileLimiter(t, true)
	a, err := l.begin(context.Background(), markA)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.count(); err != nil {
		t.Fatal(err)
	}
	if s := readCount(t, dir); s.Refusals != 1 {
		t.Fatalf("before the answer: %d refusals", s.Refusals)
	}
	a.finish(refused) // the answer was lost
	if s := readCount(t, dir); s.Refusals != 1 {
		t.Fatalf("lost answer: %d refusals", s.Refusals)
	}
}

// Steps: write garbage into the count file. Expected: the next begin repairs it
// with 3 refusals just now, says so, and nothing may be sent for 16 minutes.
func TestDamagedCountFileIsRepaired(t *testing.T) {
	l, _, dir, notes := newFileLimiter(t, false)
	if err := os.WriteFile(filepath.Join(dir, CountFile), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := l.begin(context.Background(), markA)
	var w *waitError
	if !errors.As(err, &w) || w.next.Sub(l.clock.now().wall) != capGap || !strings.Contains(err.Error(), "damaged and has been repaired") {
		t.Fatalf("damaged: %v", err)
	}
	if s := readCount(t, dir); s.Refusals != capRefusals {
		t.Fatalf("repaired with %d refusals", s.Refusals)
	}
	if len(*notes) == 0 {
		t.Fatal("not noted")
	}
}

// Steps: a count file of a newer version. Expected: a command refuses with a
// clear reason and leaves the file as it was.
func TestNewerCountFileIsLeftAlone(t *testing.T) {
	l, _, dir, _ := newFileLimiter(t, false)
	b := append(fsutil.Stamp(countText, countFormat+1), make([]byte, countSize-fsutil.StampSize)...)
	p := filepath.Join(dir, CountFile)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := l.begin(context.Background(), markA)
	if err == nil || !strings.Contains(err.Error(), "newer version") || !strings.Contains(err.Error(), "nothing was tried") {
		t.Fatalf("newer: %v", err)
	}
	if got, _ := os.ReadFile(p); string(got) != string(b) { //nolint:gosec // a test directory
		t.Fatal("file changed")
	}
}

// Steps: two refusals, then the machine starts again. Expected: the last
// refusal counts as just now, once, and that is noted.
func TestRestartCountsAsJustNow(t *testing.T) {
	l, c, _, notes := newFileLimiter(t, true)
	try(t, l, markA, refused)
	c.add(time.Minute)
	try(t, l, markA, refused)
	c.add(time.Hour) // long ago...
	c.reboot()       // ...but the machine started again: that cannot be known
	if w := waitFor(t, l, markA); w != retryEvery {
		t.Fatalf("after a restart: wait %v", w)
	}
	if len(*notes) != 1 || !strings.Contains((*notes)[0], "started again") {
		t.Fatalf("notes %q", *notes)
	}
}

// brokenStore fails where the test says.
type brokenStore struct {
	lockErr, loadErr, saveErr error
	saves                     int
	failSaveFrom              int // saves from this one on fail with saveErr; 0 = all
	st                        signInState
	took                      bool
}

func (b *brokenStore) lock(context.Context) (func(), error) {
	if b.lockErr != nil {
		return nil, b.lockErr
	}
	return func() {}, nil
}

func (b *brokenStore) load() (signInState, error) {
	if b.loadErr != nil {
		return signInState{}, b.loadErr
	}
	return b.st, nil
}

func (b *brokenStore) save(s signInState) error {
	b.saves++
	if b.saveErr != nil && b.saves >= b.failSaveFrom {
		return b.saveErr
	}
	b.st = s
	return nil
}

func (b *brokenStore) takeBack() error { b.took = true; b.loadErr = nil; return nil }
func (b *brokenStore) where() string   { return "/state/" + CountFile }

// Steps: the try cannot be written down. Expected: count returns an error, so
// the caller sends nothing.
func TestCountFailureMeansNotSent(t *testing.T) {
	st := &brokenStore{saveErr: errors.New("disk gone"), failSaveFrom: 1}
	st.st = signInState{}
	l := &limiter{store: st, clock: newClock(), service: true}
	a, err := l.begin(context.Background(), markA)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.count(); err == nil {
		t.Fatal("count succeeded without a saved count")
	}
	a.finish(refused)
}

// Steps: a count file that cannot be used, for a command and for the service.
// Expected: the command tries nothing and says how to fix it; the service
// waits 20 minutes, then tries once every 20 minutes until one succeeds, and
// reports that it counts in memory.
func TestUnusableCountFile(t *testing.T) {
	bad := errors.New("no permission here")
	cmd := &limiter{store: &brokenStore{lockErr: bad}, clock: newClock()}
	_, err := cmd.begin(context.Background(), markA)
	if err == nil || errors.Is(err, ErrSignInWait) || !strings.Contains(err.Error(), "nothing was tried") {
		t.Fatalf("command: %v", err)
	}

	c := newClock()
	svc := &limiter{store: &brokenStore{lockErr: bad}, clock: c, service: true}
	if w := waitFor(t, svc, markA); w != memoryWait {
		t.Fatalf("service, first: wait %v", w)
	}
	if mem, why := svc.counting(); !mem || why == nil {
		t.Fatal("not reported as counting in memory")
	}
	c.add(memoryWait)
	try(t, svc, markA, refused)
	if w := waitFor(t, svc, markA); w != memoryWait {
		t.Fatalf("service, after a refusal: wait %v", w)
	}
	c.add(memoryWait)
	try(t, svc, markA, succeeded)
	if w := waitFor(t, svc, markA); w != 0 {
		t.Fatalf("service, after a success: wait %v", w)
	}
	// The file is usable again: back to it, nothing in memory.
	svc.store = &brokenStore{}
	if w := waitFor(t, svc, markA); w != 0 {
		t.Fatalf("back to the file: wait %v", w)
	}
	if mem, _ := svc.counting(); mem {
		t.Fatal("still in memory")
	}
}

// Steps: the service counted in memory and its last try was refused; then the
// file is usable again. Expected: the file gets the worst case, 3 refusals.
func TestBackFromMemoryWritesWorstCase(t *testing.T) {
	c := newClock()
	st := &brokenStore{lockErr: errors.New("x")}
	l := &limiter{store: st, clock: c, service: true}
	c.add(memoryWait + waitFor(t, l, markA))
	try(t, l, markA, refused)
	st.lockErr = nil
	if w := waitFor(t, l, markA); w != capGap {
		t.Fatalf("wait %v", w)
	}
	if st.st.Refusals != capRefusals {
		t.Fatalf("refusals %d", st.st.Refusals)
	}
}

// Steps: a command finds a count file of the wrong owner. Expected: it gives
// it back to the service (removed and made again) with 3 refusals just now;
// the service itself counts in memory instead.
func TestWrongOwner(t *testing.T) {
	st := &brokenStore{loadErr: errWrongOwner}
	cmd := &limiter{store: st, clock: newClock()}
	_, err := cmd.begin(context.Background(), markA)
	if !errors.Is(err, ErrSignInWait) || !strings.Contains(err.Error(), "belongs to the service") || !st.took || st.st.Refusals != capRefusals {
		t.Fatalf("command: %v %+v", err, st)
	}
	svc := &limiter{store: &brokenStore{loadErr: errWrongOwner}, clock: newClock(), service: true}
	if w := waitFor(t, svc, markA); w != memoryWait {
		t.Fatalf("service: %v", w)
	}
}

// Steps: two processes (two limiters on one state directory). Expected: a
// refusal by one holds for the other.
func TestCountHoldsForEveryProcess(t *testing.T) {
	l1, c, dir, _ := newFileLimiter(t, true)
	l2 := &limiter{store: &fileStore{dir: dir}, clock: c}
	try(t, l1, markA, refused)
	if w := waitFor(t, l2, markA); w != retryFirst {
		t.Fatalf("other process: wait %v", w)
	}
}
