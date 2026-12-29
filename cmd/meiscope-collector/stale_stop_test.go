package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/privacy"
)

// TestHashingServiceIgnoresAStaleStop: the enrolled service of a hashing
// collector that an earlier clear run left a stop file ignores and removes it,
// because loadStop runs only after loadMode knows the key.
func TestHashingServiceIgnoresAStaleStop(t *testing.T) {
	offerMode(t)
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	key := privacy.NewKey()
	setMark(t, f.dir, key.ID())
	storeHostnameKey(t, f.dir, key.Text())
	stop := filepath.Join(f.dir, privacyStopFile)
	if err := os.WriteFile(stop, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{envStateDir: f.dir, envPrivacyMode: modeMetadataOnly}
	log := &logBuffer{}
	rt, err := newEnrolledRuntime(envOf(env), platform.Config{}, slog.New(slog.NewJSONHandler(log, nil)), f.deps())
	if err != nil {
		t.Fatal(err)
	}
	if !rt.loadMode(context.Background()) {
		t.Fatalf("the mode was not loaded: %v", rt.policyErr)
	}
	if rt.dm.isEnded() || !rt.dm.collectingAllowed() {
		t.Errorf("a hashing service is ended by the stale stop file (blocked %q)", rt.status().Blocked)
	}
	// Before the core's first answer nothing sends (by design); the stale stop
	// must not be the reason.
	if err := rt.dm.sendRefusal(); errors.Is(err, errModeMetadataOnly) {
		t.Errorf("the stale stop still refuses the send: %v", err)
	}
	if _, err := os.Stat(stop); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the stop file was not removed: %v", err)
	}
}
