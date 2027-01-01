//go:build !windows

package vault

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// countFileReadOnly makes a valid count file with one refusal in a new state
// directory and takes the write right away: the file can be read but not
// written, as one of root after a restore with sudo cp.
func countFileReadOnly(t *testing.T) (dir string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root may write every file: run as a normal user")
	}
	l, _, dir, _ := newFileLimiter(t, true)
	try(t, l, markA, refused)
	if err := os.Chmod(filepath.Join(dir, CountFile), 0o400); err != nil {
		t.Fatal(err)
	}
	return dir
}

// The three steps of the count file, each on its own (Sentinel M1 on #110).
// Steps and expected result per subtest.
func TestCountStoreSteps(t *testing.T) {
	// Lock: the state directory cannot be used. Expected: lock fails, load
	// and save are never reached.
	t.Run("lock", func(t *testing.T) {
		notDir := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(notDir, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := (&fileStore{dir: notDir}).lock(context.Background()); err == nil {
			t.Fatal("locked a state directory that is a file")
		}
	})
	// Load: a file that can be read but not written. Expected: load already
	// reports it as not usable (errWrongOwner), not only save later.
	t.Run("load, read but not written", func(t *testing.T) {
		f := &fileStore{dir: countFileReadOnly(t)}
		unlock, err := f.lock(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		if _, err := f.load(); !errors.Is(err, errWrongOwner) {
			t.Fatalf("load: %v", err)
		}
	})
	// Load: a writable file. Expected: the state that was saved.
	t.Run("load, writable", func(t *testing.T) {
		l, _, dir, _ := newFileLimiter(t, true)
		try(t, l, markA, refused)
		f := &fileStore{dir: dir}
		unlock, err := f.lock(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		if st, err := f.load(); err != nil || st.Refusals != 1 {
			t.Fatalf("load: %+v %v", st, err)
		}
	})
	// Save: the file loses its write right after it was read. Expected:
	// errWrongOwner, and the file is unchanged.
	t.Run("save, read but not written", func(t *testing.T) {
		dir := countFileReadOnly(t)
		before := readCount(t, dir)
		f := &fileStore{dir: dir}
		unlock, err := f.lock(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		if err := f.save(signInState{}); !errors.Is(err, errWrongOwner) {
			t.Fatalf("save: %v", err)
		}
		if after := readCount(t, dir); after != before {
			t.Fatalf("changed: %+v", after)
		}
	})
}

// Steps: a count file that can be read but not written; the service, then a
// command. Expected: the service counts in memory (first try after 20
// minutes) instead of failing every sign-in at count; the command gives the
// file back (written again, writable, 3 refusals just now), after which the
// service uses the file again.
func TestCountFileReadButNotWritten(t *testing.T) {
	dir := countFileReadOnly(t)
	c := newClock()
	svc := &limiter{store: &fileStore{dir: dir}, clock: c, service: true}
	if w := waitFor(t, svc, markA); w != memoryWait {
		t.Fatalf("service: wait %v", w)
	}
	if mem, why := svc.counting(); !mem || !errors.Is(why, errWrongOwner) {
		t.Fatalf("service: memory %v, %v", mem, why)
	}
	var notes []string
	cmd := &limiter{store: &fileStore{dir: dir}, clock: c, note: func(s string) { notes = append(notes, s) }}
	_, err := cmd.begin(context.Background(), markA)
	if !errors.Is(err, ErrSignInWait) || !strings.Contains(err.Error(), "belongs to the service") {
		t.Fatalf("command: %v", err)
	}
	f, err := os.OpenFile(filepath.Join(dir, CountFile), os.O_RDWR, 0) //nolint:gosec // a test directory
	if err != nil {
		t.Fatalf("not writable after the command: %v", err)
	}
	_ = f.Close()
	if st := readCount(t, dir); st.Refusals != capRefusals {
		t.Fatalf("refusals %d", st.Refusals)
	}
	c.add(capGap)
	if w := waitFor(t, svc, markA); w != 0 {
		t.Fatalf("service after the repair: wait %v", w)
	}
	if mem, _ := svc.counting(); mem {
		t.Fatal("service still counts in memory")
	}
}

// Steps: the count file is on a read-only file system (the error as the
// system gives it). Expected: the service counts in memory and says why; a
// command tries nothing and names the fixes, deleting the file among them.
func TestCountFileOnReadOnlyFileSystem(t *testing.T) {
	svc := &limiter{store: &brokenStore{loadErr: &os.PathError{Op: "open", Path: "/state/" + CountFile, Err: syscall.EROFS}}, clock: newClock(), service: true}
	if w := waitFor(t, svc, markA); w != memoryWait {
		t.Fatalf("service: wait %v", w)
	}
	if _, why := svc.counting(); why == nil || !strings.Contains(why.Error(), "read-only") {
		t.Fatalf("service: %v", why)
	}
	cmd := &limiter{store: &brokenStore{loadErr: &os.PathError{Op: "open", Path: "/state/" + CountFile, Err: syscall.EROFS}}, clock: newClock()}
	_, err := cmd.begin(context.Background(), markA)
	if err == nil || !strings.Contains(err.Error(), "nothing was tried") || !strings.Contains(err.Error(), "read-only") || !strings.Contains(err.Error(), "delete the file") {
		t.Fatalf("command: %v", err)
	}
}
