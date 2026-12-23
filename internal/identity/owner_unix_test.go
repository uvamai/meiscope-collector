//go:build !windows

package identity_test

import (
	"os"
	"path/filepath"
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
