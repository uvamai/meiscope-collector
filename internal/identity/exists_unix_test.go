//go:build !windows

package identity_test

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/identity"
)

// TestExistsUnreadableStateDirIsAnError: a state directory this user may
// not enter (a packaged install, seen by another user) and a state path
// that runs through a regular file are errors, not "not enrolled".
func TestExistsUnreadableStateDirIsAnError(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{file, filepath.Join(file, "state")} {
		if ok, err := identity.Exists(dir); ok || !errors.Is(err, syscall.ENOTDIR) {
			t.Fatalf("%s: %v, %v, want ENOTDIR", dir, ok, err)
		}
	}

	if os.Geteuid() == 0 {
		t.Skip("root reads every directory")
	}
	core := enroltest.NewCore(t)
	_, dir := enrolled(t, core)
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // restore the temp dir so it can be removed
	if ok, err := identity.Exists(dir); ok || !errors.Is(err, os.ErrPermission) {
		t.Fatalf("no permission: %v, %v, want a permission error", ok, err)
	}
}
