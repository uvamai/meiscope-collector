package main

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// TestHealthReportHasNoFreeText: the report carries only the version, the mode,
// the blocked reason and the core's mode, all fixed, so no name, host, URL or
// error text can appear.
func TestHealthReportHasNoFreeText(t *testing.T) {
	f := newEnrolledFixture(t, clock.NewFake(time.Now().Truncate(time.Second)), 0)
	rt := f.runtime(t, platform.Config{})
	body, err := json.Marshal(rt.healthReport())
	if err != nil {
		t.Fatal(err)
	}
	if len(body) > healthMaxBytes {
		t.Fatalf("report is %d bytes", len(body))
	}
	var rep healthReport
	if err := json.Unmarshal(body, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Version == "" || !slices.Contains([]string{"full", "metadata_only", "unknown"}, rep.Mode) {
		t.Fatalf("report %+v", rep)
	}
	if rep.Blocked != "" && !slices.Contains([]string{"state_directory_locked", "privacy_mode", "deny_line"}, rep.Blocked) {
		t.Fatalf("blocked %q is free text", rep.Blocked)
	}
	if rep.CoreMode != "" && !slices.Contains([]string{"full", "metadata_only", "unknown", "server_too_old"}, rep.CoreMode) {
		t.Fatalf("core_mode %q is free text", rep.CoreMode)
	}
	// The core URL of the host and its id must not be in it.
	if strings.Contains(string(body), f.core.URL) || strings.Contains(string(body), "mse1_") || strings.Contains(string(body), "PRIVATE KEY") {
		t.Fatalf("report leaks: %s", body)
	}
}

// TestHealthReportIsPosted: the report reaches the core, and it is sent while
// the service is blocked (nothing is collected or sent).
func TestHealthReportIsPosted(t *testing.T) {
	f := newEnrolledFixture(t, clock.NewFake(time.Now().Truncate(time.Second)), 0)
	rt := f.runtime(t, platform.Config{})
	// Before the lock and the mode: the service is blocked.
	if err := rt.healthOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	bodies := f.core.BodiesFor(submit.HealthPath)
	if len(bodies) != 1 {
		t.Fatalf("%d health reports reached the core", len(bodies))
	}
	var rep healthReport
	if err := json.Unmarshal(bodies[0], &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Blocked != blockedByLock {
		t.Fatalf("blocked %q, want %q (the lock is not held)", rep.Blocked, blockedByLock)
	}
	if s := f.core.SerialsFor(submit.HealthPath); len(s) != 1 || s[0] == "" {
		t.Fatalf("the health report was not sent over mTLS: %v", s)
	}
}

// TestHealthLoopPostsAndStopsAfterRefusal: the report goes out every healthEvery
// and stops with everything else on the core's 401.
func TestHealthLoopPostsAndStopsAfterRefusal(t *testing.T) {
	was := healthEvery
	healthEvery = time.Second
	t.Cleanup(func() { healthEvery = was })

	clk := clock.NewManual(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	rt := f.runtime(t, platform.Config{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); healthLoop(ctx, rt) }()

	waitSleepers(t, clk, 1)
	if n := f.core.Requests(submit.HealthPath); n != 0 {
		t.Fatalf("%d health reports before the first interval", n)
	}
	clk.Advance(2 * healthEvery)
	waitSleepers(t, clk, 1)
	if n := f.core.Requests(submit.HealthPath); n != 1 {
		t.Fatalf("%d health reports after the first interval", n)
	}
	clk.Advance(2 * healthEvery)
	waitSleepers(t, clk, 1)
	if n := f.core.Requests(submit.HealthPath); n != 2 {
		t.Fatalf("%d health reports after two intervals", n)
	}

	// A 401 stops the loop with everything else.
	f.core.Fail(submit.HealthPath, 401)
	before := f.core.Requests(submit.HealthPath)
	clk.Advance(2 * healthEvery)
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the health loop did not stop after the 401")
	}
	if n := f.core.Requests(submit.HealthPath); n != before+1 {
		t.Fatalf("%d health reports after the 401 (want one more: %d)", n, before+1)
	}
}
