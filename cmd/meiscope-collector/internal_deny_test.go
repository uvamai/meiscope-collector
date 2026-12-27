package main

import (
	"io"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/privacy"
)

// TestInternalDenyUnreadableRefusesToScan: a deny line that cannot be read
// stops the schedule before any scan, for both the scope-file and the
// enrolled path; an empty line means no extra rule.
func TestInternalDenyUnreadableRefusesToScan(t *testing.T) {
	f := newProbeFixture(t)
	f.writeScope(t, 1, nil)
	for _, bad := range []string{"not-an-address", "10.0.0.0/33", "10.0.0.0/8,", "a b"} {
		if _, err := newProbeSchedule(f.env(map[string]string{envInternalDeny: bad}), inMode(privacy.Full()), nil, io.Discard, quietLog()); err == nil ||
			!strings.Contains(err.Error(), envInternalDeny) {
			t.Errorf("deny %q: got %v, want an error naming %s", bad, err, envInternalDeny)
		}
	}
	// Empty or blank is no rule; a valid list is accepted.
	for _, ok := range []string{"", "  ", "127.0.0.0/8"} {
		if _, err := newProbeSchedule(f.env(map[string]string{envInternalDeny: ok}), inMode(privacy.Full()), nil, io.Discard, quietLog()); err != nil {
			t.Errorf("deny %q: %v", ok, err)
		}
	}
}

// TestEnrolledInternalDenyUnreadable: the enrolled path refuses an unreadable
// deny line at start too.
func TestEnrolledInternalDenyUnreadable(t *testing.T) {
	f := newEnrolledFixture(t, clock.NewFake(time.Now().Truncate(time.Second)), 0)
	f.env[envInternalDeny] = "not-an-address"
	if _, err := newEnrolledRuntime(f.getenv, platform.Config{}, quietLog(), f.deps()); err == nil ||
		!strings.Contains(err.Error(), envInternalDeny) {
		t.Fatalf("got %v, want an error naming %s", err, envInternalDeny)
	}
}
