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

	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/testpki"
)

// TestInspectAsRoot: root may look at the identity of the service's user, which
// Load refuses. Whatever else that user or a third one could put there is
// refused.
func TestInspectAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: run by the root step of the unit job in .github/workflows/pr.yml")
	}
	const uid, gid, third = 61693, 61694, 61695
	ca := testpki.NewRoot(t, "core CA", time.Now())
	key, cred := creds(t, ca, scopeKey(t, "k1"))
	base := t.TempDir()
	secret := filepath.Join(base, "secret") // a file of root elsewhere
	if err := os.WriteFile(secret, []byte("a secret of root"), 0o600); err != nil {
		t.Fatal(err)
	}
	give := func(p string, uid int) error { return os.Chown(p, uid, gid) }
	for name, c := range map[string]struct {
		spoil func(dir string) error
		want  string // empty: it works
	}{
		"as the service left it": {func(string) error { return nil }, ""},
		"a file of root":         {func(d string) error { return give(filepath.Join(d, "ca.pem"), 0) }, ""},
		"a CA others can read":   {func(d string) error { return os.Chmod(filepath.Join(d, "ca.pem"), 0o644) }, ""}, //nolint:gosec // no secret
		"no identity":            {func(d string) error { return os.Remove(filepath.Join(d, "identity.pem")) }, "not enrolled"},
		"a file of a third user": {func(d string) error { return give(filepath.Join(d, "identity.json"), third) }, "it belongs to uid 61695"},
		"a link": {func(d string) error {
			p := filepath.Join(d, "scope-keys.json")
			return errors.Join(os.Remove(p), os.Symlink(secret, p))
		}, "it is a link"},
		"a second name": {func(d string) error {
			p := filepath.Join(d, "ca.pem")
			return errors.Join(os.Remove(p), os.Link(secret, p))
		}, "it has a second name"},
		"a pipe": {func(d string) error {
			p := filepath.Join(d, "ca.pem")
			return errors.Join(os.Remove(p), syscall.Mkfifo(p, 0o600), give(p, uid))
		}, "not a regular file"},
		"too large": {func(d string) error { return os.Truncate(filepath.Join(d, "ca.pem"), 2<<20) }, "too large"},
		"a key others can read": {func(d string) error {
			return os.Chmod(filepath.Join(d, "identity.pem"), 0o640) //nolint:gosec // the mode that is refused
		}, "open to other users"},
		"a CA others can write": {func(d string) error {
			return os.Chmod(filepath.Join(d, "ca.pem"), 0o620) //nolint:gosec // as above
		}, "open to other users"},
		"a directory others can write": {func(d string) error { return os.Chmod(d, 0o770) }, "lets other users change it"}, //nolint:gosec // as above
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			if err := errors.Join(os.Mkdir(dir, 0o700), give(dir, uid)); err != nil {
				t.Fatal(err)
			}
			if _, err := identity.Save(dir, "https://core.example", key, cred); err != nil {
				t.Fatal(err)
			}
			if err := c.spoil(dir); err != nil {
				t.Fatal(err)
			}
			got, err := identity.Inspect(dir)
			if c.want == "" && (err != nil || got.CollectorID != cred.CollectorID) {
				t.Errorf("%+v, %v", got, err)
			}
			if c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "secret of root")) {
				t.Errorf("%v, want %q", err, c.want)
			}
			// What connects to the core never accepts another user's identity.
			if _, err := identity.Load(dir); err == nil {
				t.Error("Load accepts it as root")
			}
		})
	}
	// A directory of root itself: the rules of Load.
	dir := filepath.Join(t.TempDir(), "state")
	if _, err := identity.Save(dir, "https://core.example", key, cred); err != nil {
		t.Fatal(err)
	}
	if _, err := identity.Inspect(dir); err != nil {
		t.Error(err)
	}
	if err := give(filepath.Join(dir, "ca.pem"), third); err != nil {
		t.Fatal(err)
	}
	if _, err := identity.Inspect(dir); err == nil || !strings.Contains(err.Error(), "owned by uid 61695") {
		t.Errorf("a file of another user in a directory of root: %v", err)
	}
}

// TestInspectAsAnyoneElse: only root gets the wider rule; for everybody else
// Inspect refuses what Load refuses.
func TestInspectAsAnyoneElse(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root has a rule of its own")
	}
	ca := testpki.NewRoot(t, "core CA", time.Now())
	key, cred := creds(t, ca, scopeKey(t, "k1"))
	dir := filepath.Join(t.TempDir(), "state")
	if _, err := identity.Save(dir, "https://core.example", key, cred); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "ca.pem"), 0o620); err != nil { //nolint:gosec // the mode that is refused
		t.Fatal(err)
	}
	_, want := identity.Load(dir)
	if _, err := identity.Inspect(dir); err == nil || want == nil || err.Error() != want.Error() {
		t.Errorf("%v, want %v", err, want)
	}
}
