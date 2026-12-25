//go:build !windows

package identity_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/testpki"
)

// ownerOf is the uid and gid of the file at path, not following a link.
func ownerOf(t *testing.T, path string) (uint32, uint32) {
	t.Helper()
	st, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	s := st.Sys().(*syscall.Stat_t)
	return s.Uid, s.Gid
}

// TestSaveHandsTheIdentityToTheOwnerOfTheStateDirectory: the packaged
// service's dynamic user owns the state directory from its first start, and
// "enrol" runs as root. The files must end up with the directory's owner, or
// the service cannot read its own identity. The owner is changed on the
// temporary file's descriptor, never on a path, so a hard link or a symbolic
// link that the directory's owner planted under a final name is replaced by
// the rename and its target keeps its owner and content (Sentinel F-1 on
// collector #39). Each file must already belong to that owner at the moment
// it appears under its final name (Sentinel P40-5 on collector #40). Needs
// root (it changes owners): CI runs it in the "unit" job of pr.yml.
func TestSaveHandsTheIdentityToTheOwnerOfTheStateDirectory(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: run by the root step of the unit job in .github/workflows/pr.yml")
	}
	const uid, gid = 61693, 61694
	names := []string{"ca.pem", "scope-keys.json", "identity.json", "identity.pem"}
	ca := testpki.NewRoot(t, "core CA", time.Now())
	key, cred := creds(t, ca, scopeKey(t, "k1"))

	base := t.TempDir()
	dir := filepath.Join(base, "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(dir, uid, gid); err != nil {
		t.Fatal(err)
	}
	// Root-owned files outside the directory, on the same filesystem, linked
	// in under two of the final names: one hard link, one symbolic link.
	hardVictim := filepath.Join(base, "hard-victim")
	softVictim := filepath.Join(base, "soft-victim")
	for _, v := range []string{hardVictim, softVictim} {
		if err := os.WriteFile(v, []byte("victim"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(hardVictim, filepath.Join(dir, "ca.pem")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(softVictim, filepath.Join(dir, "identity.pem")); err != nil {
		t.Fatal(err)
	}

	// The owner of each file at the moment it gets its final name, read
	// through the directory handle Save works with, inside the rename step
	// itself. A file that is renamed first and given to the owner by name
	// afterwards (the shape of collector #39, which root could be made to
	// apply to a file elsewhere) still belongs to root at that moment.
	type ids struct{ uid, gid uint32 }
	atRename := map[string]ids{}
	restore := identity.OnRename(func(root *os.Root, name string) {
		st, err := root.Lstat(name)
		if err != nil {
			t.Errorf("%s after its rename: %v", name, err)
			return
		}
		s := st.Sys().(*syscall.Stat_t)
		atRename[name] = ids{s.Uid, s.Gid}
	})
	_, err := identity.Save(dir, "https://core.example", key, cred)
	restore()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if got, ok := atRename[n]; !ok || got != (ids{uid, gid}) {
			t.Errorf("%s: owner %d:%d when it got its final name (renamed: %t), want %d:%d: the owner must be set through the descriptor before the rename, never by name after it", n, got.uid, got.gid, ok, uid, gid)
		}
		p := filepath.Join(dir, n)
		st, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		if !st.Mode().IsRegular() {
			t.Errorf("%s: mode %v, want a regular file", n, st.Mode())
		}
		if s := st.Sys().(*syscall.Stat_t); s.Nlink != 1 {
			t.Errorf("%s: %d links, want 1 (the planted link must be replaced)", n, s.Nlink)
		}
		if u, g := ownerOf(t, p); u != uid || g != gid {
			t.Errorf("%s: owner %d:%d, want %d:%d", n, u, g, uid, gid)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v, want 0600", n, st.Mode().Perm())
		}
	}
	for _, v := range []string{hardVictim, softVictim} {
		if u, g := ownerOf(t, v); u != 0 || g != 0 {
			t.Errorf("%s: the link's target changed owner to %d:%d", filepath.Base(v), u, g)
		}
		b, err := os.ReadFile(filepath.Clean(v))
		if err != nil {
			t.Fatal(err)
		}
		if string(b) != "victim" {
			t.Errorf("%s: the link's target was written to: %q", filepath.Base(v), b)
		}
	}
	// No temporary file is left behind.
	ents, err := besidesTheLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != len(names) {
		t.Errorf("state directory holds %d entries, want %d", len(ents), len(names))
	}

	// A directory that root owns is left alone.
	rootDir := filepath.Join(base, "root-state")
	if err := errors.Join(os.Mkdir(rootDir, 0o700), os.Chown(rootDir, 0, gid)); err != nil {
		t.Fatal(err)
	}
	key, cred = creds(t, ca, scopeKey(t, "k1"))
	if _, err := identity.Save(rootDir, "https://core.example", key, cred); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if u, g := ownerOf(t, filepath.Join(rootDir, n)); u != 0 || g != 0 {
			t.Errorf("root-owned directory: %s owner %d:%d, want 0:0", n, u, g)
		}
	}
}

// TestSaveAsRootKeepsToTheDirectoryItOpened: root enrols into a state
// directory that its owner (the service's user) swaps for a link to a
// directory of another user right after Save opened it, before the first
// file. The mode and the owner must be taken from, and applied to, the
// directory Save opened, never through its path: a chmod by path would open
// the other user's directory and leave the opened one group-readable, and
// an owner read by path would give the identity to the other user (Sentinel
// P41-2 on collector #41). Needs root (it changes owners): CI runs it in the
// root step of the unit job.
func TestSaveAsRootKeepsToTheDirectoryItOpened(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: run by the root step of the unit job in .github/workflows/pr.yml")
	}
	const uid, gid = 61693, 61694           // the service's user, owner of the state directory
	const otherUID, otherGID = 61695, 61696 // the owner of the directory swapped in
	ca := testpki.NewRoot(t, "core CA", time.Now())
	key, cred := creds(t, ca, scopeKey(t, "k1"))

	base := t.TempDir()
	dir, moved, other := filepath.Join(base, "state"), filepath.Join(base, "state-moved"), filepath.Join(base, "other")
	for _, d := range []struct {
		path     string
		uid, gid int
	}{{dir, uid, gid}, {other, otherUID, otherGID}} {
		if err := os.Mkdir(d.path, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d.path, 0o750); err != nil { //nolint:gosec // the test needs group-readable directories
			t.Fatal(err)
		}
		if err := os.Chown(d.path, d.uid, d.gid); err != nil {
			t.Fatal(err)
		}
	}
	swapped := false
	restore := identity.OnOpen(func(*os.Root) {
		if err := os.Rename(dir, moved); err != nil {
			t.Errorf("swap: %v", err)
			return
		}
		if err := os.Symlink(other, dir); err != nil {
			t.Errorf("swap: %v", err)
			return
		}
		swapped = true
	})
	_, err := identity.Save(dir, "https://core.example", key, cred)
	restore()
	if err != nil || !swapped {
		t.Fatalf("save: %v (swapped %t)", err, swapped)
	}

	st, err := os.Stat(moved)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o700 {
		t.Errorf("the opened directory: mode %v, want 0700", st.Mode().Perm())
	}
	ents, err := besidesTheLock(moved)
	if err != nil || len(ents) != len(identityFiles) {
		t.Fatalf("the opened directory holds %d entries (%v), want the %d identity files", len(ents), err, len(identityFiles))
	}
	for _, n := range identityFiles {
		if u, g := ownerOf(t, filepath.Join(moved, n)); u != uid || g != gid {
			t.Errorf("%s: owner %d:%d, want the opened directory's owner %d:%d", n, u, g, uid, gid)
		}
	}

	st, err = os.Stat(other)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o750 {
		t.Errorf("the directory swapped in: mode changed to %v, want 0750 as it was", st.Mode().Perm())
	}
	if u, g := ownerOf(t, other); u != otherUID || g != otherGID {
		t.Errorf("the directory swapped in: owner changed to %d:%d", u, g)
	}
	if ents, err := os.ReadDir(other); err != nil || len(ents) != 0 {
		t.Errorf("the directory swapped in holds %d entries (%v), want none", len(ents), err)
	}
}

// TestCheckHandOverAsRootWithoutCAPCHOWN: root without CAP_CHOWN cannot give
// the identity files to the owner of the state directory. enrol checks that
// before it spends the enrolment code (Sentinel P40-10 on collector #40);
// the check leaves nothing behind either way. Needs root and setpriv: the
// test runs itself again without the capability.
func TestCheckHandOverAsRootWithoutCAPCHOWN(t *testing.T) {
	if dir := os.Getenv("MEISCOPE_TEST_HANDOVER_DIR"); dir != "" {
		err := identity.CheckHandOver(dir)
		if err == nil || !strings.Contains(err.Error(), "CAP_CHOWN") || !strings.Contains(err.Error(), "The enrolment code was not used") {
			t.Fatalf("without CAP_CHOWN: %v, want the hand-over error", err)
		}
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root: run by the root step of the unit job in .github/workflows/pr.yml")
	}
	setpriv, err := exec.LookPath("setpriv")
	if err != nil {
		t.Skip("needs setpriv (util-linux)")
	}
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(dir, 61693, 61694); err != nil {
		t.Fatal(err)
	}
	if err := identity.CheckHandOver(dir); err != nil {
		t.Fatalf("root with CAP_CHOWN: %v", err)
	}
	cmd := exec.Command(setpriv, "--inh-caps=-chown", "--bounding-set=-chown", os.Args[0], "-test.run=^TestCheckHandOverAsRootWithoutCAPCHOWN$", "-test.count=1") //nolint:gosec // the test binary itself
	cmd.Env = append(os.Environ(), "MEISCOPE_TEST_HANDOVER_DIR="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if ents, err := besidesTheLock(dir); err != nil || len(ents) != 0 {
		t.Fatalf("the check left %v behind (%v)", ents, err)
	}
	if err := identity.CheckHandOver(filepath.Join(dir, "missing")); err != nil {
		t.Fatalf("a directory that Save creates: %v", err)
	}
}

// TestCheckHandOverNeverWidensAnotherUsersDirectory: root makes a directory
// of another user owner-only, but gives that user no right the directory did
// not have; the owner stays, and nothing is left behind (Sentinel C44-4 on
// collector #44). Needs root: CI runs it in the root step of the unit job.
func TestCheckHandOverNeverWidensAnotherUsersDirectory(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: run by the root step of the unit job in .github/workflows/pr.yml")
	}
	const uid, gid = 61693, 61694
	for _, c := range []struct {
		name       string
		mode, want os.FileMode
		ok         bool
	}{
		{"0755 is narrowed", 0o755, 0o700, true},
		{"sticky is refused", 0o700 | os.ModeSticky, 0o700 | os.ModeSticky, false},
		{"0500 is refused", 0o500, 0o500, false},
		{"0600 is refused", 0o600, 0o600, false},
		{"0300 is refused", 0o300, 0o300, false},
		{"0050 is refused", 0o050, 0o050, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chown(dir, uid, gid); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, c.mode); err != nil {
				t.Fatal(err)
			}
			err := identity.CheckHandOver(dir)
			if (err == nil) != c.ok || (err != nil && !strings.Contains(err.Error(), "The enrolment code was not used")) {
				t.Fatalf("check: %v, want success %t", err, c.ok)
			}
			st, err := os.Stat(dir)
			if err != nil {
				t.Fatal(err)
			}
			if got := st.Mode() & (os.ModePerm | os.ModeSticky); got != c.want {
				t.Errorf("mode %v, want %v", got, c.want)
			}
			if u, g := ownerOf(t, dir); u != uid || g != gid {
				t.Errorf("owner %d:%d, want %d:%d", u, g, uid, gid)
			}
			if ents, err := besidesTheLock(dir); err != nil || len(ents) != 0 {
				t.Errorf("the check left %v behind (%v)", ents, err)
			}
		})
	}
}
