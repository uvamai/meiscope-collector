//go:build !windows

package identity_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/testpki"
)

// TestSaveMakesAnExistingStateDirectoryOwnerOnly: a state directory that
// exists with group access (0750) is set to 0700 by Save, so that Load,
// which refuses anything else, can read the identity just written. Every
// other test hands Save a directory that is 0700 already (Sentinel D-1 on
// collector #42).
func TestSaveMakesAnExistingStateDirectoryOwnerOnly(t *testing.T) {
	ca := testpki.NewRoot(t, "core CA", time.Now())
	key, cred := creds(t, ca, scopeKey(t, "k1"))
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750); err != nil { //nolint:gosec // the test needs a group-readable directory
		t.Fatal(err)
	}
	if _, err := identity.Save(dir, "https://core.example", key, cred); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o700 {
		t.Errorf("state directory mode %v after Save, want 0700", st.Mode().Perm())
	}
	if _, err := identity.Load(dir); err != nil {
		t.Errorf("the saved identity does not load: %v", err)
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
	if ents, err := os.ReadDir(target); err != nil || len(ents) != 0 {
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
		if ents, err := os.ReadDir(d); err != nil || len(ents) != 0 {
			t.Errorf("%s: %v left behind (%v)", filepath.Base(d), ents, err)
		}
	}
}
