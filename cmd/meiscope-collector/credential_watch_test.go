package main

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/privacy"
)

// credentialWatchFixture is an enrolled runtime in metadata-only mode whose
// credential file holds key, with its log captured and the mode loaded.
func credentialWatchFixture(t *testing.T) (clk *clock.Fake, rt *enrolledRuntime, log *logBuffer, dir string, key privacy.Key) {
	t.Helper()
	offerMode(t)
	clk = clock.NewFake(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	f.env[envInternalAllow] = "10.0.0.0/8"
	key = privacy.NewKey()
	setMark(t, f.dir, key.ID())
	storeHostnameKey(t, f.dir, key.Text())
	env := map[string]string{envStateDir: f.dir, envPrivacyMode: modeMetadataOnly, envInternalAllow: "10.0.0.0/8"}
	log = &logBuffer{}
	rt, err := newEnrolledRuntime(envOf(env), platform.Config{}, slog.New(slog.NewJSONHandler(log, nil)), f.deps())
	if err != nil {
		t.Fatal(err)
	}
	if !rt.loadMode(context.Background()) {
		t.Fatalf("the mode was not loaded: %v", rt.policyErr)
	}
	return clk, rt, log, f.dir, key
}

// TestCredentialFileCheckedEveryMinute: the credential file is read at start.
// Later a change of its bytes logs one line without a path or content and
// applies the key checks again; an unchanged file does nothing.
func TestCredentialFileCheckedEveryMinute(t *testing.T) {
	clk, rt, log, dir, key := credentialWatchFixture(t)
	other := privacy.NewKey()
	warns := func() []string { return log.messages(t, "WARN") }
	check := func(step time.Duration) {
		t.Helper()
		clk.Advance(step)
		rt.idle()
	}
	check(time.Minute) // unchanged, plain file
	if got := warns(); len(got) != 0 {
		t.Fatalf("%d lines for an unchanged file: %v", len(got), got)
	}
	// Another key in the file: the key checks no longer accept it.
	storeHostnameKey(t, dir, other.Text())
	check(30 * time.Second)
	if got := warns(); len(got) != 0 {
		t.Fatalf("the file was checked before a minute: %v", got)
	}
	check(30 * time.Second)
	if got := warns(); len(got) != 1 || rt.mayCollect() || rt.policyErr == nil {
		t.Fatalf("%d lines, collects %t, error %v; want one line and blocked", len(got), rt.mayCollect(), rt.policyErr)
	}
	if s := log.String(); strings.Contains(s, dir) || strings.Contains(s, other.Text()) || strings.Contains(s, "mck1:") {
		t.Fatalf("the log shows a path or a key: %s", s)
	}
	check(time.Minute) // same new bytes
	if got := warns(); len(got) != 1 {
		t.Fatalf("%d lines for unchanged new bytes: %v", len(got), got)
	}
	// The right key is back: the checks accept it again, with one line.
	storeHostnameKey(t, dir, key.Text())
	check(time.Minute)
	if got := warns(); len(got) != 2 || !rt.mayCollect() || rt.currentMode().KeyID() != key.ID() {
		t.Fatalf("%d lines, collects %t, key %q; want two lines and the key again", len(got), rt.mayCollect(), rt.currentMode().KeyID())
	}
}

// TestCredentialFileCheckedEveryMinuteUnreadable: an unreadable credential file
// logs one line without a path and blocks the service. It is skipped where the
// file cannot be made unreadable for the user running the test.
func TestCredentialFileCheckedEveryMinuteUnreadable(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("cannot make the credential file unreadable for this user")
	}
	clk, rt, log, dir, key := credentialWatchFixture(t)
	credFile := filepath.Join(dir, credential.DefaultFile)
	if err := os.Chmod(credFile, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(credFile, 0o600) })
	clk.Advance(time.Minute)
	rt.idle()
	warns := log.messages(t, "WARN")
	if len(warns) != 1 || rt.mayCollect() || rt.policyErr == nil {
		t.Fatalf("%d lines, collects %t, error %v; want one line and blocked", len(warns), rt.mayCollect(), rt.policyErr)
	}
	if strings.Contains(warns[0], dir) || strings.Contains(warns[0], key.Text()) {
		t.Fatalf("the line shows a path or a key: %s", warns[0])
	}
	clk.Advance(time.Minute) // still unreadable
	rt.idle()
	if got := log.messages(t, "WARN"); len(got) != 1 {
		t.Fatalf("%d lines while still unreadable: %v", len(got), got)
	}
}
