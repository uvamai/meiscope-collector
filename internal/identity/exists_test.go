package identity_test

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/identity"
)

// TestExistsSeparatesMissingFromUnreadable: only a missing identity file is
// "not enrolled". A state directory that cannot be examined is an error that
// names the directory, never "not enrolled".
func TestExistsSeparatesMissingFromUnreadable(t *testing.T) {
	for _, dir := range []string{t.TempDir(), filepath.Join(t.TempDir(), "missing")} {
		if ok, err := identity.Exists(dir); ok || err != nil {
			t.Fatalf("%s: %v, %v, want false and no error", dir, ok, err)
		}
	}
	// A NUL in the path cannot be looked up on any platform (EINVAL).
	bad := filepath.Join(t.TempDir(), "state\x00dir")
	ok, err := identity.Exists(bad)
	if ok || err == nil {
		t.Fatalf("a path that cannot be examined: %v, %v, want an error", ok, err)
	}
	msg := err.Error()
	for _, want := range []string{bad, "the identity could not be read", "MEISCOPE_STATE_DIR"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q lacks %q", msg, want)
		}
	}
	if strings.Contains(msg, "not enrolled") {
		t.Errorf("an unreadable state directory reported as not enrolled: %v", err)
	}
	var pe *fs.PathError
	if !errors.As(err, &pe) {
		t.Errorf("the stat error is not wrapped: %v", err)
	}
}
