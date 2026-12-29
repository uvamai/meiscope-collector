package main

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/privacy"
)

// recheckRuntime is a service in full mode with one credential, for the gap
// tests of the one-minute re-check.
func recheckRuntime(t *testing.T) (*enrolledFixture, *clock.Fake, *enrolledRuntime, *logBuffer) {
	t.Helper()
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	storeCredentials(t, f.dir, `{"api_token":"one"}`)
	log := &logBuffer{}
	rt, err := newEnrolledRuntime(f.getenv, platform.Config{}, slog.New(slog.NewJSONHandler(log, nil)), f.deps())
	if err != nil {
		t.Fatal(err)
	}
	rt.shown = &logMode{}
	if !rt.loadMode(context.Background()) {
		t.Fatalf("the mode was not loaded: %v", rt.policyErr)
	}
	return f, clk, rt, log
}

// TestRecheckChangedModeBlocksUntilRestart: a valid OTHER mode (a hostname key
// with its mark appears) at the re-check blocks the service with the
// mode-changed text, and nothing lifts that block but a restart.
func TestRecheckChangedModeBlocksUntilRestart(t *testing.T) {
	offerMode(t) // the changed-to mode must be a valid one
	f, clk, rt, log := recheckRuntime(t)
	key := privacy.NewKey()
	setMark(t, f.dir, key.ID())
	storeHostnameKey(t, f.dir, key.Text())
	f.env[envPrivacyMode] = modeMetadataOnly // the new mode is complete and valid
	clk.Advance(time.Minute)
	rt.idle()
	if rt.shown.current().Valid() {
		t.Fatal("a changed mode did not block the service")
	}
	if !strings.Contains(log.String(), "the privacy mode changed") {
		t.Errorf("the mode change is not in the log: %s", log.String())
	}
	// Ten more minutes with everything in place: the block stays (restart only).
	for range 10 {
		clk.Advance(time.Minute)
		rt.idle()
	}
	if rt.shown.current().Valid() {
		t.Error("the mode-changed block lifted without a restart")
	}
}

// TestRecheckRunsOnAnEarlyTick: a serve tick that comes one second early must
// not push the check to the next minute (the slack).
func TestRecheckRunsOnAnEarlyTick(t *testing.T) {
	f, clk, rt, log := recheckRuntime(t)
	rt.idle() // the first check; the next is due in a minute
	if err := os.WriteFile(filepath.Join(f.dir, credential.DefaultFile), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Minute - time.Second) // the second tick is one second early
	rt.idle()
	if rt.shown.current().Valid() {
		t.Fatalf("the early tick skipped the check; log: %s", log.String())
	}
}
