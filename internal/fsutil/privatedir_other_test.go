//go:build !windows

package fsutil

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// TestCheckPrivateDir: a directory only its owner can change is accepted; a
// group- or world-writable one, or one owned by another user, is refused.
func TestCheckPrivateDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := CheckPrivateDir(dir); err != nil {
		t.Fatalf("0750 directory of this user refused: %v", err)
	}
	for _, mode := range []fs.FileMode{0o770, 0o757, 0o777} {
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if err := CheckPrivateDir(dir); !errors.Is(err, ErrDirNotPrivate) {
			t.Fatalf("mode %o: %v, want ErrDirNotPrivate", mode, err)
		}
	}
	// Another owner cannot be made without root; the rule is checked directly.
	if dirProblem(0o700, 501, 502) == "" {
		t.Fatal("a directory of another user accepted")
	}
	if dirProblem(0o755, 0, 502) != "" || dirProblem(0o700, 502, 502) != "" {
		t.Fatal("a root-owned or own private directory refused")
	}
}
