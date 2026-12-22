//go:build !windows

package identity

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestSaveHandsTheIdentityToTheOwnerOfTheStateDirectory: the packaged
// service's dynamic user owns the state directory from its first start, and
// "enrol" runs as root. The files must end up with the directory's owner, or
// the service cannot read its own identity. Needs root (it changes owners).
func TestSaveHandsTheIdentityToTheOwnerOfTheStateDirectory(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: run by the install test")
	}
	const uid, gid = 61693, 61694
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(dir, uid, gid); err != nil {
		t.Fatal(err)
	}
	names := []string{caFile, scopeKeysFile, metaFile, identityFile}
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A link planted in the directory must not move the owner of its target.
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, caFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, caFile)); err != nil {
		t.Fatal(err)
	}
	if err := handOver(dir, names); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		st, err := os.Lstat(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		s := st.Sys().(*syscall.Stat_t)
		if s.Uid != uid || s.Gid != gid {
			t.Errorf("%s: owner %d:%d, want %d:%d", n, s.Uid, s.Gid, uid, gid)
		}
	}
	st, err := os.Stat(victim)
	if err != nil {
		t.Fatal(err)
	}
	if s := st.Sys().(*syscall.Stat_t); s.Uid != 0 {
		t.Errorf("the link's target changed owner to %d", s.Uid)
	}

	// A directory that root owns is left alone.
	rootDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootDir, identityFile), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := handOver(rootDir, []string{identityFile}); err != nil {
		t.Fatal(err)
	}
	st, err = os.Stat(filepath.Join(rootDir, identityFile))
	if err != nil {
		t.Fatal(err)
	}
	if s := st.Sys().(*syscall.Stat_t); s.Uid != 0 {
		t.Errorf("root-owned directory: file owner %d, want 0", s.Uid)
	}
}
