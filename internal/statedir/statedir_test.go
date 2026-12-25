package statedir

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
)

func must(t *testing.T, errs ...error) {
	t.Helper()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
}

func openTest(t *testing.T) (*Dir, string) {
	t.Helper()
	dir := t.TempDir()
	d, err := Open(dir)
	must(t, err)
	t.Cleanup(func() { _ = d.Close() })
	return d, dir
}

func names(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	must(t, err)
	var s []string
	for _, e := range entries {
		s = append(s, e.Name())
	}
	return strings.Join(s, " ")
}

func TestWriteAndRead(t *testing.T) {
	d, dir := openTest(t)
	must(t, fsutil.CreateNew(d, "a", []byte("one")))
	if err := fsutil.CreateNew(d, "a", []byte("two")); !errors.Is(err, fs.ErrExist) {
		t.Errorf("made twice: %v", err)
	}
	b, _, err := d.Read("a", 3)
	if err != nil || string(b) != "one" {
		t.Errorf("%q, %v", b, err)
	}
	if _, _, err := d.Read("a", 2); !errors.Is(err, ErrTooLarge) {
		t.Errorf("over the limit: %v", err)
	}
	must(t, fsutil.Replace(d, "a", []byte("three")))
	if b, _, err := d.Read("a", 9); err != nil || string(b) != "three" {
		t.Errorf("%q, %v", b, err)
	}
	if got := names(t, dir); got != "a" {
		t.Errorf("left behind: %s", got)
	}
	if _, _, err := d.Read("b", 1); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
}

// TestNamesAreEntries: no call takes a path, which could lead through a
// directory or link that another user put there.
func TestNamesAreEntries(t *testing.T) {
	d, dir := openTest(t)
	must(t, os.Mkdir(filepath.Join(dir, "sub"), 0o700))
	for _, name := range []string{"", "..", "sub/a", "../a", filepath.Join(dir, "a")} {
		_, _, readErr := d.Read(name, 1)
		_, openErr := d.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		_, lockErr := d.Lock(context.Background(), name, Exclusive, 0)
		_, _, tempErr := d.CreateTemp("sub", "x*")
		_, dirErr := d.ReadDir("sub")
		for what, err := range map[string]error{
			"read": readErr, "make": openErr, "lock": lockErr, "temporary": tempErr, "list": dirErr, "sync": d.SyncDir("sub"),
			"remove": d.Remove(name), "rename": d.Rename("a", name), "link": d.Link("a", name), "mkdir": d.Mkdir(name, 0o700),
		} {
			if !errors.Is(err, ErrRefused) {
				t.Errorf("%s %q: %v", what, name, err)
			}
		}
	}
}

// TestNothingChangesBeforeTheCheck: these flags act on a file while it is
// being opened.
func TestNothingChangesBeforeTheCheck(t *testing.T) {
	d, dir := openTest(t)
	must(t, os.WriteFile(filepath.Join(dir, "a"), []byte("x"), 0o600))
	for _, flag := range []int{os.O_RDWR | os.O_TRUNC, os.O_RDWR | os.O_CREATE} {
		if _, err := d.OpenFile("a", flag, 0o600); !errors.Is(err, ErrRefused) {
			t.Errorf("flag %#x: %v", flag, err)
		}
	}
	if b, _, err := d.Read("a", 1); err != nil || string(b) != "x" {
		t.Errorf("%q, %v", b, err)
	}
}

func TestClean(t *testing.T) {
	d, dir := openTest(t)
	for _, n := range []string{".a-1", ".a-XYZ", ".a-b-1", ".a", "a-1", ".b-1"} {
		must(t, os.WriteFile(filepath.Join(dir, n), nil, 0o600))
	}
	must(t, os.Mkdir(filepath.Join(dir, ".a-2"), 0o700), d.Clean("a"))
	if got := names(t, dir); got != ".a .a-2 .a-b-1 .b-1 a-1" {
		t.Errorf("left: %s", got)
	}
}

// TestTheNumberOfEntriesIsLimited: the owner of the directory can fill it, and
// root reads the names into its memory.
func TestTheNumberOfEntriesIsLimited(t *testing.T) {
	defer func(n int) { entryLimit = n }(entryLimit)
	entryLimit = 3
	d, dir := openTest(t)
	for i, n := range []string{"a", "b", ".c-1"} {
		must(t, os.WriteFile(filepath.Join(dir, n), nil, 0o600))
		if i == 0 {
			continue
		}
		// One below the limit, then at it.
		entries, err := d.ReadDir(".")
		_, leftErr := d.Leftovers("c")
		if err := errors.Join(err, leftErr, d.Clean("x")); err != nil || len(entries) != i+1 {
			t.Errorf("%d entries with a limit of 3: %v, %v", i+1, entries, err)
		}
	}
	must(t, os.WriteFile(filepath.Join(dir, "d"), nil, 0o600))
	_, readErr := d.ReadDir(".")
	_, leftErr := d.Leftovers("c")
	for what, err := range map[string]error{"ReadDir": readErr, "Leftovers": leftErr, "Clean": d.Clean("c")} {
		if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "more than 3 entries") {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestLock(t *testing.T) {
	d, dir := openTest(t)
	take := func(m Mode, wait time.Duration) (*Lock, error) {
		return d.Lock(context.Background(), "x.lock", m, wait)
	}
	a, err := take(Exclusive, 0)
	must(t, err)
	for _, m := range []Mode{Exclusive, Shared} {
		start := time.Now()
		if _, err := take(m, 200*time.Millisecond); !errors.Is(err, ErrLocked) || !strings.Contains(err.Error(), filepath.Join(dir, "x.lock")) {
			t.Errorf("held: %v", err)
		}
		if waited := time.Since(start); waited < 200*time.Millisecond || waited > 5*time.Second {
			t.Errorf("waited %s", waited)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	if _, err := d.Lock(ctx, "x.lock", Exclusive, time.Minute); !errors.Is(err, context.Canceled) {
		t.Errorf("interrupted: %v", err)
	}
	held := a
	time.AfterFunc(100*time.Millisecond, func() { _ = held.Unlock() })
	b, err := take(Shared, time.Minute)
	must(t, err)
	c, err := take(Shared, 0)
	must(t, err)
	if _, err := take(Exclusive, 0); !errors.Is(err, ErrLocked) {
		t.Errorf("exclusive beside shared: %v", err)
	}
	must(t, b.Unlock(), c.Unlock())
	if a, err = take(Exclusive, 0); err != nil {
		t.Fatal(err)
	}
	must(t, a.Unlock())
	if got := names(t, dir); got != "x.lock" {
		t.Errorf("entries: %s", got)
	}
}

const envHolder = "TEST_LOCK_HOLDER"

// TestACrashLeavesNoLock: the process that has the lock is killed.
func TestACrashLeavesNoLock(t *testing.T) {
	if dir := os.Getenv(envHolder); dir != "" {
		d, err := Open(dir)
		must(t, err)
		l, err := d.Lock(context.Background(), "x.lock", Exclusive, 0)
		must(t, err, fsutil.CreateNew(d, "held", nil))
		time.Sleep(time.Minute)
		_ = l.Unlock()
		return
	}
	d, dir := openTest(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestACrashLeavesNoLock$") //nolint:gosec // the test binary itself
	cmd.Env = append(os.Environ(), envHolder+"="+dir)
	must(t, cmd.Start())
	for range 600 {
		if _, err := os.Stat(filepath.Join(dir, "held")); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := d.Lock(context.Background(), "x.lock", Exclusive, 0); !errors.Is(err, ErrLocked) {
		t.Errorf("while the other process lives: %v", err)
	}
	must(t, cmd.Process.Kill())
	_ = cmd.Wait()
	l, err := d.Lock(context.Background(), "x.lock", Exclusive, 5*time.Second)
	must(t, err)
	must(t, l.Unlock())
}
