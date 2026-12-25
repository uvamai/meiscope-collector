//go:build !windows

package identity_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/testpki"
)

// TestSaveMakesAnExistingStateDirectoryOwnerOnly: a state directory that
// exists with group access (0750) is set to 0700 by Save, so that Load,
// which refuses anything else, can read the identity just written. Every
// other test hands Save a directory that is 0700 already (Sentinel D-1 on
// collector #42).
//
// Save does this whatever else the directory holds: only the check before an
// enrolment refuses a directory that seems to be shared (Sentinel C44-D2).
func TestSaveMakesAnExistingStateDirectoryOwnerOnly(t *testing.T) {
	ca := testpki.NewRoot(t, "core CA", time.Now())
	for _, mode := range []os.FileMode{0o750, 0o700 | os.ModeSticky} {
		t.Run(mode.String(), func(t *testing.T) {
			key, cred := creds(t, ca, scopeKey(t, "k1"))
			dir := filepath.Join(t.TempDir(), "state")
			if err := os.MkdirAll(filepath.Join(dir, "something-else"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, mode); err != nil {
				t.Fatal(err)
			}
			if _, err := identity.Save(dir, "https://core.example", key, cred); err != nil {
				t.Fatal(err)
			}
			st, err := os.Stat(dir)
			if err != nil {
				t.Fatal(err)
			}
			if got := st.Mode() & (os.ModePerm | os.ModeSticky); got != 0o700 {
				t.Errorf("state directory mode %v after Save, want 0700", got)
			}
			if _, err := identity.Load(dir); err != nil {
				t.Errorf("the saved identity does not load: %v", err)
			}
		})
	}
}

// TestCheckHandOverDoesNotCreateThroughALink: the state directory's path may
// be a link to a directory (systemd makes one for a dynamic user), but a
// link that leads nowhere is an error, not a directory to create at its
// target.
func TestCheckHandOverDoesNotCreateThroughALink(t *testing.T) {
	base := t.TempDir()
	target, link := filepath.Join(base, "target"), filepath.Join(base, "state")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := identity.CheckHandOver(link); err == nil || !strings.Contains(err.Error(), "The enrolment code was not used") {
		t.Fatalf("a link that leads nowhere: %v, want an error", err)
	}
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the link's target was created (%v)", err)
	}
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := identity.CheckHandOver(link); err != nil {
		t.Fatalf("a link to a directory: %v", err)
	}
	if ents, err := besidesTheLock(target); err != nil || len(ents) != 0 {
		t.Fatalf("the check left %v behind (%v)", ents, err)
	}
}

// TestCheckHandOverStaysInTheDirectoryItOpened: the path is swapped for a
// link to another directory right after it was opened; the check works on the
// directory it opened, and the other one is not touched.
func TestCheckHandOverStaysInTheDirectoryItOpened(t *testing.T) {
	base := t.TempDir()
	dir, moved, other := filepath.Join(base, "state"), filepath.Join(base, "moved"), filepath.Join(base, "other")
	for _, d := range []string{dir, other} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o750); err != nil { //nolint:gosec // the test needs group-readable directories
			t.Fatal(err)
		}
	}
	restore := identity.OnOpen(func(*os.Root) {
		if err := errors.Join(os.Rename(dir, moved), os.Symlink(other, dir)); err != nil {
			t.Errorf("swap: %v", err)
		}
	})
	seen := 0
	unhook := identity.OnRename(func(*os.Root, string) {
		seen++
		if ents, err := os.ReadDir(moved); err != nil || len(ents) != 1 {
			t.Errorf("the probe is not in the directory that was opened: %v (%v)", ents, err)
		}
	})
	err := identity.CheckHandOver(dir)
	unhook()
	restore()
	if err != nil || seen != 1 {
		t.Fatalf("check: %v (%d probes)", err, seen)
	}
	for d, want := range map[string]os.FileMode{moved: 0o700, other: 0o750} {
		st, err := os.Stat(d)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != want {
			t.Errorf("%s: mode %v, want %v", filepath.Base(d), st.Mode().Perm(), want)
		}
		if ents, err := besidesTheLock(d); err != nil || len(ents) != 0 {
			t.Errorf("%s: %v left behind (%v)", filepath.Base(d), ents, err)
		}
	}
}

// TestCheckHandOverReportsAFailedWrite: a state directory whose file system
// is full is found out by the check, before the code is spent. The probe is
// at least as large as an identity that was really saved, so a file system
// with less room than that cannot pass, and it is gone afterwards (Sentinel
// C44-D1 on collector #44).
func TestCheckHandOverReportsAFailedWrite(t *testing.T) {
	_, saved := enrolled(t, enroltest.NewCore(t))
	ents, err := besidesTheLock(saved)
	if err != nil {
		t.Fatal(err)
	}
	var identitySize int64
	for _, e := range ents {
		fi, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		identitySize += fi.Size()
	}
	if len(ents) != len(identityFiles) || identitySize == 0 {
		t.Fatalf("the saved identity: %v, %d bytes", ents, identitySize)
	}

	dir := filepath.Join(t.TempDir(), "state")
	var probed []int64
	restore := identity.FailRename(func(root *os.Root, tmp string) error {
		fi, err := root.Stat(tmp)
		if err != nil {
			t.Errorf("the probe: %v", err)
			return err
		}
		probed = append(probed, fi.Size())
		return syscall.ENOSPC
	})
	err = identity.CheckHandOver(dir)
	restore()
	if !errors.Is(err, syscall.ENOSPC) || !strings.Contains(err.Error(), "The enrolment code was not used") {
		t.Fatalf("a failed write: %v, want ENOSPC and that the code was not used", err)
	}
	if len(probed) != 1 || probed[0] < identitySize {
		t.Fatalf("probes of %v bytes, want one of at least the %d of a saved identity", probed, identitySize)
	}
	if ents, err := os.ReadDir(dir); err != nil || len(ents) != 0 {
		t.Fatalf("the check left %v behind (%v)", ents, err)
	}
}

// TestCheckHandOverKnowsOnlyItsOwnNames: in a directory that is not
// owner-only yet, an entry is the collector's by its whole name, or as a
// temporary file of such a name; a similar name is somebody else's (Sentinel
// C44-E2).
func TestCheckHandOverKnowsOnlyItsOwnNames(t *testing.T) {
	const other, mine = "belongs to others", "is the collector's"
	for name, want := range map[string]string{
		"lost+found": mine, "ca.pem": mine, "scope-keys.json": mine, "identity.json": mine, "identity.pem": mine, "buf": mine,
		".ca.pem.X": mine, ".ca.pem-X": mine, ".buf-X": mine, ".buf.X": mine, ".enrol-check-X": mine, "..enrol-check-X.Y": mine,
		"ca.pem.X": other, "ca.pem-X": other, ".ca.pem": other, ".ca.pemX": other, "Xca.pem": other, "ca.pe": other, "buf2": other, ".buf2": other,
		"enrol-check-X": other, "...enrol-check-X": other, "X.enrol-check-X": other, ".enrol-checkX": other, "lost+found2": other,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // the test needs a directory that is not owner-only yet
				t.Fatal(err)
			}
			mode := os.FileMode(0o700)
			if want == other {
				mode = 0o755
			}
			err := identity.CheckHandOver(dir, "buf")
			if (err != nil) != (want == other) {
				t.Errorf("check: %v, but %s %s", err, name, want)
			}
			if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != mode {
				t.Errorf("mode %v (%v), want %v", st.Mode().Perm(), err, mode)
			}
		})
	}
}

// TestCheckHandOverLeavesAnOwnerOnlyDirectoryAlone: a directory that is 0700
// is the collector's whatever it holds, and no mode is set on it again: a
// chmod would clear the setgid bit, and fail for root without CAP_FOWNER.
func TestCheckHandOverLeavesAnOwnerOnlyDirectoryAlone(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	if err := identity.CheckHandOver(dir); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(dir); err != nil || st.Mode() != os.ModeDir|0o700|os.ModeSetgid {
		t.Fatalf("mode %v (%v), want it as it was", st.Mode(), err)
	}
}

// TestCheckHandOverRestoresTheCallersOwnDirectory: the rule that a directory
// is never opened up is about another user's; the caller's own is set to
// 0700 whatever it was (Sentinel C44-D4 on collector #44).
func TestCheckHandOverRestoresTheCallersOwnDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	if err := identity.CheckHandOver(dir); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o700 {
		t.Fatalf("mode %v, want 0700", st.Mode().Perm())
	}
}

// TestCheckHandOverRefusesADirectoryInPlaceOfAFile: Save cannot replace a
// directory by one of its files, whichever it is, so the check says so
// before the code is spent. A link of that name is replaced, not followed
// (Sentinel C44-D5 on collector #44). The names are those of a saved
// identity.
func TestCheckHandOverRefusesADirectoryInPlaceOfAFile(t *testing.T) {
	_, saved := enrolled(t, enroltest.NewCore(t))
	ents, err := besidesTheLock(saved)
	if err != nil || len(ents) != len(identityFiles) {
		t.Fatalf("the saved identity: %v (%v)", ents, err)
	}
	for _, e := range ents {
		t.Run(e.Name(), func(t *testing.T) {
			dir := t.TempDir()
			name := filepath.Join(dir, e.Name())
			if err := os.Mkdir(name, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // the test needs a directory that is not owner-only yet
				t.Fatal(err)
			}
			err := identity.CheckHandOver(dir)
			if err == nil || !strings.Contains(err.Error(), "holds a directory named "+e.Name()+", where enrol writes a file: move it away.") || !strings.Contains(err.Error(), "The enrolment code was not used") {
				t.Fatalf("check: %v, want an error that names %s", err, e.Name())
			}
			// A directory that is refused stays as it was (Sentinel C44-E5).
			if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o755 {
				t.Errorf("mode %v (%v), want 0755 as before the check", st.Mode().Perm(), err)
			}
			if ents, err := os.ReadDir(dir); err != nil || len(ents) != 1 {
				t.Fatalf("the check left %v (%v)", ents, err)
			}
			if err := errors.Join(os.Remove(name), os.Symlink(t.TempDir(), name)); err != nil {
				t.Fatal(err)
			}
			if err := identity.CheckHandOver(dir); err != nil {
				t.Fatalf("a link to a directory: %v", err)
			}
		})
	}
}

// brokenDir is an open directory on a file system that fails.
type brokenDir struct {
	*os.File
	stat, read error
}

func (d brokenDir) Stat() (os.FileInfo, error) {
	st, err := d.File.Stat()
	return st, errors.Join(err, d.stat)
}

func (d brokenDir) Readdirnames(n int) ([]string, error) {
	if d.read != nil {
		return nil, d.read
	}
	return d.File.Readdirnames(n) // io.EOF at the end, which must stay itself
}

// TestStateDirectoryStepsReportAFailure: a directory or an entry that cannot
// be looked at is an error; it is not taken for one that is in order
// (Sentinel C44-E2, C44-E5).
func TestStateDirectoryStepsReportAFailure(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // a directory that is not owner-only yet, so that its entries are read
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	d, err := root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if err := errors.Join(identity.NotShared(root, nil), identity.NoneInTheWay(root), identity.UsedByOthers(brokenDir{File: d}, nil)); err != nil {
		t.Fatalf("control, an empty directory: %v", err)
	}
	if err := identity.UsedByOthers(brokenDir{File: d, stat: syscall.EIO}, nil); !errors.Is(err, syscall.EIO) {
		t.Errorf("its mode cannot be read: %v, want EIO", err)
	}
	if err := identity.UsedByOthers(brokenDir{File: d, read: syscall.EIO}, nil); !errors.Is(err, syscall.EIO) {
		t.Errorf("its entries cannot be read: %v, want EIO", err)
	}
	if err := identity.Narrow(brokenDir{File: d, stat: syscall.EIO}); !errors.Is(err, syscall.EIO) {
		t.Errorf("its mode cannot be read before it is set: %v, want EIO", err)
	}
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	if err := identity.HandOverError(root); os.Geteuid() == 0 && !errors.Is(err, os.ErrClosed) {
		t.Errorf("root cannot read its owner: %v, want ErrClosed", err)
	}
	if err := identity.NotShared(root, nil); !errors.Is(err, os.ErrClosed) {
		t.Errorf("it cannot be opened: %v, want ErrClosed", err)
	}
	if err := identity.NoneInTheWay(root); !errors.Is(err, os.ErrClosed) {
		t.Errorf("an entry cannot be looked at: %v, want ErrClosed", err)
	}
	if err := identity.OwnerOnly(root); !errors.Is(err, os.ErrClosed) {
		t.Errorf("its mode cannot be set: %v, want ErrClosed", err)
	}
}

// TestCheckHandOverNeedsTheOwner: with the owner of the directory unknown,
// the files would stay with root and the service could not read them. The
// check stops before the code is used.
func TestCheckHandOverNeedsTheOwner(t *testing.T) {
	restore := identity.FailHandOver(syscall.EIO)
	defer restore()
	dir := t.TempDir()
	if err := identity.CheckHandOver(dir); !errors.Is(err, syscall.EIO) || !strings.Contains(err.Error(), "The enrolment code was not used") {
		t.Fatalf("check: %v, want EIO and that the code was not used", err)
	}
	if ents, err := os.ReadDir(dir); err != nil || len(ents) != 0 {
		t.Fatalf("the check left %v behind (%v)", ents, err)
	}
}

// TestCheckHandOverNeedsToSeeWhatIsInTheWay: in a directory of the caller's
// that has no search right the entries can be listed but not looked at. The
// check stops there and does not guess: a directory in place of ca.pem would
// otherwise come to light only after the code is spent (Sentinel C44-E5).
func TestCheckHandOverNeedsToSeeWhatIsInTheWay(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may look at every entry")
	}
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(filepath.Join(dir, "ca.pem"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o600); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }() //nolint:gosec // a directory needs x; so that it can be removed
	err := identity.CheckHandOver(dir)
	if err == nil || !strings.Contains(err.Error(), "The enrolment code was not used") {
		t.Fatalf("check: %v, want an error that says the code was not used", err)
	}
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v (%v), want 0600 as before the check", st.Mode().Perm(), err)
	}
}
