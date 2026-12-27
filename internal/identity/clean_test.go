package identity_test

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/statedir/lockelsewhere"
	"github.com/uvamai/meiscope-collector/internal/testpki"
)

// kept is what an enrolled state directory holds: the identity and its lock.
var kept = append([]string{identity.LockFile}, identityFiles...)

func exists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Lstat(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

// leftBehind puts a file into dir under the temporary name that Save really
// uses for the private key, as a crash before the rename leaves it.
func leftBehind(t *testing.T, dir string) string {
	t.Helper()
	tmp := ""
	ca := testpki.NewRoot(t, "core CA", time.Now())
	key, cred := creds(t, ca, scopeKey(t, "k1"))
	restore := identity.FailRename(func(_ *os.Root, name string) error { tmp = name; return errors.New("stopped") })
	_, err := identity.Save(filepath.Join(t.TempDir(), "state"), "https://core.example", key, cred)
	restore()
	name := strings.Replace(tmp, ".ca.pem-", ".identity.pem-", 1)
	if err == nil || name == tmp {
		t.Fatalf("no temporary name: %q, %v", tmp, err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("private key"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestCleanRemovesWhatACrashLeft: a file with a private key does not stay
// after an interrupted enrolment or renewal, and nothing else goes.
func TestCleanRemovesWhatACrashLeft(t *testing.T) {
	_, dir := enrolled(t, enroltest.NewCore(t))
	left := leftBehind(t, dir)
	others := []string{".identity.pem", ".identity.pem-a-b", "identity.pem-X", ".notes-X"}
	for _, n := range others {
		if err := os.WriteFile(filepath.Join(dir, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := identity.Clean(dir); err != nil {
		t.Fatal(err)
	}
	if exists(t, left) {
		t.Error("the file with the key is still there")
	}
	for _, n := range slices.Concat(others, kept) {
		if !exists(t, filepath.Join(dir, n)) {
			t.Errorf("%s is gone", n)
		}
	}
	if _, err := identity.Load(dir); err != nil {
		t.Error(err)
	}
}

// TestCleanChangesNothingWithoutNeed: a service that was never enrolled, or
// whose directory it may not write to, starts as before.
func TestCleanChangesNothingWithoutNeed(t *testing.T) {
	dir := t.TempDir()
	if err := errors.Join(identity.Clean(dir), identity.Clean(filepath.Join(dir, "missing"))); err != nil {
		t.Error(err)
	}
	if ents, err := os.ReadDir(dir); err != nil || len(ents) != 0 {
		t.Errorf("%v, %v", ents, err)
	}
}

// TestCleanWaitsForAWriter: the temporary file of a process that is writing
// right now looks the same as one that a crash left.
func TestCleanWaitsForAWriter(t *testing.T) {
	_, dir := enrolled(t, enroltest.NewCore(t))
	d, err := statedir.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	lock, err := d.Lock(context.Background(), identity.LockFile, statedir.Exclusive, 0)
	if err != nil {
		t.Fatal(err)
	}
	left := leftBehind(t, dir)
	done := make(chan error, 1)
	go func() { done <- identity.Clean(dir) }()
	select {
	case err := <-done:
		t.Fatalf("did not wait: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if !exists(t, left) {
		t.Error("the writer's file is gone")
	}
	if err := errors.Join(lock.Unlock(), <-done); err != nil {
		t.Error(err)
	}
	if exists(t, left) {
		t.Error("not removed afterwards")
	}
}

// TestSaveAndReplaceHoldTheLock, so that Clean in another process does not
// take their files, and remove what an earlier crash left.
func TestSaveAndReplaceHoldTheLock(t *testing.T) {
	ca := testpki.NewRoot(t, "core CA", time.Now())
	key, cred := creds(t, ca, scopeKey(t, "k1"))
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	renames := 0
	restore := identity.OnRename(func(root *os.Root, _ string) {
		renames++
		d, err := statedir.New(root)
		if err != nil {
			t.Error(err)
			return
		}
		if l, err := d.Lock(context.Background(), identity.LockFile, statedir.Exclusive, 0); !errors.Is(err, statedir.ErrLocked) {
			t.Errorf("the lock is free: %v", err)
			if l != nil {
				_ = l.Unlock()
			}
		}
	})
	defer restore()
	left := filepath.Join(dir, ".identity.pem-LEFT")
	crash := func() error { return os.WriteFile(left, []byte("private key"), 0o600) }
	err := crash()
	s, saveErr := identity.Save(dir, "https://core.example", key, cred)
	if err := errors.Join(err, saveErr); err != nil {
		t.Fatal(err)
	}
	if exists(t, left) {
		t.Error("save: what a crash left is still there")
	}
	if err := errors.Join(crash(), s.Replace(key, cred)); err != nil {
		t.Fatal(err)
	}
	if exists(t, left) {
		t.Error("replace: what a crash left is still there")
	}
	if renames != 2*len(identityFiles) {
		t.Errorf("%d files written", renames)
	}
}

// TestCheckHandOverTriesTheLock: Save needs it, and by then the code is spent.
func TestCheckHandOverTriesTheLock(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, identity.LockFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := identity.CheckHandOver(dir); err == nil || !strings.Contains(err.Error(), identity.LockFile) || !strings.Contains(err.Error(), "The enrolment code was not used") {
		t.Errorf("%v", err)
	}
}

// fullDir is a directory that another user filled with names that look like
// the collector's own.
type fullDir struct {
	t     *testing.T
	given int
}

func (*fullDir) Stat() (os.FileInfo, error) { return openMode{}, nil }

func (d *fullDir) Readdirnames(n int) ([]string, error) {
	if n <= 0 || n > 10_000 {
		d.t.Errorf("asked for %d names at once", n)
		return nil, nil
	}
	if d.given += n; d.given > 10*statedir.MaxEntries {
		d.t.Fatal("no limit")
	}
	return slices.Repeat([]string{".ca.pem-X"}, n), nil
}

type openMode struct{ os.FileInfo }

func (openMode) Mode() os.FileMode { return os.ModeDir | 0o755 }

// TestAFullDirectoryIsRefused before its names fill the memory of root.
func TestAFullDirectoryIsRefused(t *testing.T) {
	d := &fullDir{t: t}
	if err := identity.UsedByOthers(d, nil); err == nil || !strings.Contains(err.Error(), "more than 100000 entries") {
		t.Errorf("%v", err)
	}
}

// lockIsFree reports whether another process could take one of the locks that
// an enrolment holds in dir right now.
func lockIsFree(t *testing.T, dir string) bool {
	t.Helper()
	mode, files := lockelsewhere.Free(t, dir, statedir.PrivacyLock), lockelsewhere.Free(t, dir, statedir.IdentityLock)
	if mode != files {
		t.Errorf("free: %s %t, %s %t", statedir.PrivacyLock, mode, statedir.IdentityLock, files)
	}
	return mode || files
}

// TestAReservationHoldsTheLockUntilItIsReleased: between the check of the
// directory and the writing of the identity an enrolment code is spent, and
// in that time no other writer and no clean-up may get the lock.
func TestAReservationHoldsTheLockUntilItIsReleased(t *testing.T) {
	ca := testpki.NewRoot(t, "core CA", time.Now())
	key, cred := creds(t, ca, scopeKey(t, "k1"))
	dir := filepath.Join(t.TempDir(), "state")
	r, err := identity.Reserve(dir)
	if err != nil {
		t.Fatal(err)
	}
	if lockIsFree(t, dir) {
		t.Fatal("after Reserve the lock is free")
	}
	left := filepath.Join(dir, ".identity.pem-LEFT")
	if err := os.WriteFile(left, []byte("private key"), 0o600); err != nil {
		t.Fatal(err)
	}
	renames := 0
	restore := identity.OnRename(func(*os.Root, string) {
		renames++
		if lockIsFree(t, dir) {
			t.Error("while the identity is written the lock is free")
		}
	})
	_, err = r.Save("https://core.example", key, cred)
	restore()
	if err != nil {
		t.Fatal(err)
	}
	if renames != len(identityFiles) || exists(t, left) {
		t.Errorf("%d files written; what a crash left is there: %v", renames, exists(t, left))
	}
	if lockIsFree(t, dir) {
		t.Error("after Save and before Release the lock is free")
	}
	if err := errors.Join(r.Release(), r.Release()); err != nil {
		t.Error(err)
	}
	if !lockIsFree(t, dir) {
		t.Error("after Release the lock is held")
	}
	if _, err := identity.Load(dir); err != nil {
		t.Error(err)
	}
	// A reservation that was given back does not write: its lock is gone.
	before, err := os.Lstat(filepath.Join(dir, "identity.pem"))
	if err != nil {
		t.Fatal(err)
	}
	otherKey, otherCred := creds(t, ca, scopeKey(t, "k1"))
	if _, err := r.Save("https://core.example", otherKey, otherCred); err == nil || !strings.Contains(err.Error(), "given back") {
		t.Errorf("Save after Release: %v", err)
	}
	// A save puts a new file in the place of the old one.
	if after, err := os.Lstat(filepath.Join(dir, "identity.pem")); err != nil || !os.SameFile(before, after) {
		t.Errorf("Save after Release wrote the identity (%v)", err)
	}
}

// TestReserveKeepsTheCodeWhileAnotherWrites: a second enrol, or one beside the
// service or another writer, waits and then stops before its code is spent. A writer that is
// done in time is waited for.
func TestReserveKeepsTheCodeWhileAnotherWrites(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		lock string
		mode statedir.Mode
		says string
	}{
		{statedir.PrivacyLock, statedir.Exclusive, "stop the service first"}, // another enrol
		{statedir.PrivacyLock, statedir.Shared, "stop the service first"},    // the service
		{statedir.IdentityLock, statedir.Exclusive, "is writing the identity"},
	} {
		short := identity.SetLockWait(300 * time.Millisecond)
		release := lockelsewhere.Hold(t, dir, c.lock, c.mode)
		_, err := identity.Reserve(dir)
		if !errors.Is(err, statedir.ErrLocked) || !strings.Contains(err.Error(), c.says) || !strings.Contains(err.Error(), "The enrolment code was not used") {
			t.Errorf("%s: %v", c.lock, err)
		}
		short()
		// Neither lock is kept after the refusal: this process can take both.
		long := identity.SetLockWait(time.Minute)
		time.AfterFunc(100*time.Millisecond, release)
		r, err := identity.Reserve(dir)
		if err != nil {
			t.Fatalf("%s, given back in time: %v", c.lock, err)
		}
		if err := r.Release(); err != nil {
			t.Error(err)
		}
		long()
	}
}

// TestTheLockIsNotAnotherUsersFile: a directory that is open to others and
// holds only the lock of an earlier enrol is not taken for one that somebody
// else uses. With a file of somebody else in it, it is.
func TestTheLockIsNotAnotherUsersFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes only")
	}
	dir := t.TempDir()
	if err := identity.CheckHandOver(dir); err != nil {
		t.Fatal(err)
	}
	if !exists(t, filepath.Join(dir, identity.LockFile)) {
		t.Fatal("the check left no lock file")
	}
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // a directory that is open to others
		t.Fatal(err)
	}
	if err := identity.CheckHandOver(dir); err != nil {
		t.Errorf("only the lock file: %v", err)
	}
	if err := errors.Join(os.Chmod(dir, 0o755), os.WriteFile(filepath.Join(dir, "notes"), nil, 0o600)); err != nil { //nolint:gosec // as above
		t.Fatal(err)
	}
	if err := identity.CheckHandOver(dir); err == nil || !strings.Contains(err.Error(), "notes") {
		t.Errorf("with a file of somebody else: %v", err)
	}
}
