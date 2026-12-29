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
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/statedir/lockelsewhere"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// The shipped build (mode not offered). Blocked at the start; then the
// credential file is moved away or repaired while the service runs. A service
// that starts blocked must stay blocked until it is restarted.
func TestStartBlockStaysUntilRestart(t *testing.T) {
	for name, c := range map[string]struct {
		start, change func(t *testing.T, dir string)
	}{
		"key without mark, file moved away": {
			func(t *testing.T, dir string) { storeHostnameKey(t, dir, privacy.NewKey().Text()) },
			func(t *testing.T, dir string) {
				if err := os.Rename(filepath.Join(dir, credential.DefaultFile), filepath.Join(dir, "away")); err != nil {
					t.Fatal(err)
				}
			},
		},
		"damaged file, moved away": {
			func(t *testing.T, dir string) {
				storeHostnameKey(t, dir, privacy.NewKey().Text())
				_ = os.WriteFile(filepath.Join(dir, credential.DefaultFile), []byte("x"), 0o600)
			},
			func(_ *testing.T, dir string) { _ = os.Remove(filepath.Join(dir, credential.DefaultFile)) },
		},
		"damaged file, repaired": {
			func(t *testing.T, dir string) {
				storeCredentials(t, dir, `{"a":"b"}`)
				_ = os.WriteFile(filepath.Join(dir, credential.DefaultFile), []byte("x"), 0o600)
			},
			func(t *testing.T, dir string) { storeCredentials(t, dir, `{"a":"b"}`) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			clk := clock.NewManual(time.Now().Truncate(time.Second))
			f := newEnrolledFixture(t, clk, 0)
			cs, _ := fakeCTServices(t)
			f.env[envCTInterval] = "1h"
			f.env["MEISCOPE_CT_CERTSPOTTER_URL"], f.env["MEISCOPE_CT_CRTSH_FALLBACK"] = cs.URL, "false"
			f.core.Submit.SetDomains("owned.example")
			f.core.SetScopes(corePayload(t, "scope-a", 1, clk.Now()))
			c.start(t, f.dir)
			log := &logBuffer{}
			rt, err := newEnrolledRuntime(f.getenv, platform.Config{}, slog.New(slog.NewJSONHandler(log, nil)), f.deps())
			if err != nil {
				t.Fatal(err)
			}
			runUntilTheEnd(t, rt)
			waitSleepers(t, clk, 2)
			src, _ := rt.sched.source()
			t.Logf("start: blocked=%q collects=%t scopes offered=%d", rt.status().Blocked, rt.mayCollect(), len(src))
			c.change(t, f.dir)
			clk.Advance(61 * time.Second)
			rt.idle()
			for range 3 { // three hours: CT is due each hour
				waitSleepers(t, clk, 2)
				clk.Advance(time.Hour)
				rt.idle()
			}
			waitSleepers(t, clk, 2)
			src, _ = rt.sched.source()
			st := rt.status()
			t.Logf("after: blocked=%q collects=%t clear=%t scopes offered=%d ct=%+v domain requests=%d", st.Blocked, rt.mayCollect(),
				rt.currentMode().Epoch() == privacy.ClearEpoch, len(src), st.CT, f.core.Requests(submit.OwnedDomainsPath))
			t.Logf("log: %s", log.String())
			if rt.mayCollect() {
				t.Error("a blocked service sends names as they are without a restart")
			}
			if st.Blocked != blockedByMode {
				t.Errorf("a blocked service is not shown as blocked: %q", st.Blocked)
			}
			if st.CT.Enabled {
				t.Error("CT is shown enabled although polling never started")
			}
		})
	}
}

// Both files are put back from a backup, as the message advises, the credential
// file first, and the minute ends between the two copies.
func TestRestoreInTwoStepsResumes(t *testing.T) {
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	storeCredentials(t, f.dir, `{"a":"b"}`)
	log := &logBuffer{}
	rt, err := newEnrolledRuntime(f.getenv, platform.Config{}, slog.New(slog.NewJSONHandler(log, nil)), f.deps())
	if err != nil || !rt.loadMode(context.Background()) {
		t.Fatal(err, rt.policyErr)
	}
	other := t.TempDir()
	storeCredentials(t, other, `{"a":"b"}`)
	cp := func(n string) {
		b, _ := os.ReadFile(filepath.Join(other, n))                            //nolint:gosec // G304: a path under a test directory
		if err := os.WriteFile(filepath.Join(f.dir, n), b, 0o600); err != nil { //nolint:gosec // G703: a path under a test directory
			t.Fatal(err)
		}
	}
	cp(credential.DefaultFile)
	clk.Advance(time.Minute)
	rt.idle()
	cp(credential.DefaultKeyFile)
	for range 120 {
		clk.Advance(time.Minute)
		rt.idle()
	}
	t.Logf("two hours later: collects=%t blocked by %v\nlog: %s", rt.mayCollect(), rt.policyErr, log.String())
	if !rt.mayCollect() {
		t.Error("blocked for good although both files are right; the log has no reason")
	}
}

// TestCredentialFileRemovedIsAChange: a credential file that is gone counts as
// a change, so the service looks again. In full mode it goes on: a missing
// file is no key, and no mark or setting is there.
func TestCredentialFileRemovedIsAChange(t *testing.T) {
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	storeCredentials(t, f.dir, `{"api_token":"one"}`)
	log := &logBuffer{}
	rt, err := newEnrolledRuntime(f.getenv, platform.Config{}, slog.New(slog.NewJSONHandler(log, nil)), f.deps())
	if err != nil {
		t.Fatal(err)
	}
	if !rt.loadMode(context.Background()) {
		t.Fatalf("the mode was not loaded: %v", rt.policyErr)
	}
	if err := os.Remove(filepath.Join(f.dir, credential.DefaultFile)); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Minute)
	rt.idle()
	if n := log.count(t, "WARN", fileChangedMessage); n != 1 {
		t.Fatalf("the removed file was reported %d times, want once", n)
	}
	if !rt.mayCollect() {
		t.Fatalf("a removed file in full mode blocks the service: %v", rt.policyErr)
	}
}

// TestTheSecondCredentialPlaceIsWatched: when the settings name a credential
// file elsewhere, the one in the state directory is watched too; a key that
// appears there blocks the service as the named one would.
func TestTheSecondCredentialPlaceIsWatched(t *testing.T) {
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	other := t.TempDir()
	storeCredentials(t, other, `{"api_token":"one"}`)
	storeCredentials(t, f.dir, `{"api_token":"one"}`)
	f.env[envCredentialFile] = filepath.Join(other, credential.DefaultFile)
	f.env[envCredentialKey] = filepath.Join(other, credential.DefaultKeyFile)
	log := &logBuffer{}
	rt, err := newEnrolledRuntime(f.getenv, platform.Config{}, slog.New(slog.NewJSONHandler(log, nil)), f.deps())
	if err != nil {
		t.Fatal(err)
	}
	if !rt.loadMode(context.Background()) {
		t.Fatalf("the mode was not loaded: %v", rt.policyErr)
	}
	storeHostnameKey(t, f.dir, privacy.NewKey().Text()) // in the second place only
	clk.Advance(time.Minute)
	rt.idle()
	if n := log.count(t, "WARN", fileChangedMessage); n != 1 {
		t.Fatalf("the second place was not watched: %d change lines", n)
	}
	if rt.mayCollect() {
		t.Fatal("a key in the second place did not block the service")
	}
}

// TestRecheckSetsTheLogMode: when the re-check blocks the service, the log
// follows it and shows no name any more.
func TestRecheckSetsTheLogMode(t *testing.T) {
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
	if !rt.shown.current().Valid() {
		t.Fatal("the log mode is not the full mode before the re-check")
	}
	if err := os.WriteFile(filepath.Join(f.dir, credential.DefaultFile), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Minute)
	rt.idle()
	if rt.shown.current().Valid() {
		t.Fatalf("the log mode is still valid after the re-check blocked the service: %q", rt.shown.current().Epoch())
	}
}

// fullModeRuntime is an enrolled runtime in full mode (no hostname key, no
// mark) with CT polling and one credential, for the re-check tests.
func fullModeRuntime(t *testing.T) (*enrolledFixture, *clock.Manual, *enrolledRuntime, *logBuffer) {
	t.Helper()
	clk := clock.NewManual(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	cs, _ := fakeCTServices(t)
	f.env[envCTInterval] = "1h"
	f.env["MEISCOPE_CT_CERTSPOTTER_URL"], f.env["MEISCOPE_CT_CRTSH_FALLBACK"] = cs.URL, "false"
	f.core.Submit.SetDomains("owned.example")
	f.core.SetScopes(corePayload(t, "scope-a", 1, clk.Now()))
	storeCredentials(t, f.dir, `{"api_token":"one"}`)
	log := &logBuffer{}
	rt, err := newEnrolledRuntime(f.getenv, platform.Config{}, slog.New(slog.NewJSONHandler(log, nil)), f.deps())
	if err != nil {
		t.Fatal(err)
	}
	return f, clk, rt, log
}

// TestRecheckBlockSurvivesRemovedFile: a service that the one-minute re-check
// blocked stays blocked when the credential file is moved away, as the text
// advises: it must not go back to clear names without a restart. The two cases
// are a hostname key without a mark that appears, and a damaged file.
func TestRecheckBlockSurvivesRemovedFile(t *testing.T) {
	for name, c := range map[string]struct {
		block, remove func(t *testing.T, dir string)
	}{
		"a key without a mark appears": {
			func(t *testing.T, dir string) { storeHostnameKey(t, dir, privacy.NewKey().Text()) },
			func(_ *testing.T, dir string) { _ = os.Remove(filepath.Join(dir, credential.DefaultFile)) },
		},
		"the file is damaged": {
			func(_ *testing.T, dir string) {
				_ = os.WriteFile(filepath.Join(dir, credential.DefaultFile), []byte("x"), 0o600)
			},
			func(_ *testing.T, dir string) { _ = os.Remove(filepath.Join(dir, credential.DefaultFile)) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, clk, rt, log := fullModeRuntime(t)
			runUntilTheEnd(t, rt)
			waitSleepers(t, clk, 3)
			c.block(t, f.dir)
			clk.Advance(time.Minute)
			waitSleepers(t, clk, 3)
			rt.idle()
			if rt.mayCollect() {
				t.Fatal("the re-check did not block the service")
			}
			c.remove(t, f.dir)
			clk.Advance(time.Minute)
			waitSleepers(t, clk, 3)
			rt.idle()
			st := rt.status()
			t.Logf("blocked=%q clear=%t\nlog: %s", st.Blocked, rt.currentMode().Epoch() == privacy.ClearEpoch, log.String())
			if rt.mayCollect() {
				t.Error("a blocked service went back to clear names when the file was removed")
			}
			if st.Blocked != blockedByMode {
				t.Errorf("a blocked service is not shown as blocked: %q", st.Blocked)
			}
			if strings.Contains(log.String(), "restart the service") {
				t.Error("the re-check block asked for a restart although it goes on by itself")
			}
			if !strings.Contains(log.String(), "checked again every minute") {
				t.Error("the re-check block does not say it is checked every minute")
			}
		})
	}
}

// TestNoRecheckBeforeTheModeIsLoaded: while the service still waits for the
// lock, a change of the credential file must not run the re-check, whose
// "privacy mode changed" line would be a lie (nothing was loaded yet).
func TestNoRecheckBeforeTheModeIsLoaded(t *testing.T) {
	f, clk, rt, log := fullModeRuntime(t)
	release := lockelsewhere.Hold(t, f.dir, statedir.PrivacyLock, statedir.Exclusive)
	runUntilTheEnd(t, rt)
	waitSleepers(t, clk, 2)
	storeCredentials(t, f.dir, `{"api_token":"two"}`)
	clk.Advance(time.Minute)
	waitSleepers(t, clk, 2)
	rt.idle()
	if strings.Contains(log.String(), "the privacy mode changed") {
		t.Fatalf("the re-check ran before the mode was loaded: %s", log.String())
	}
	release()
	clk.Advance(time.Minute)
	waitSleepers(t, clk, 3)
	rt.idle()
	if !rt.mayCollect() {
		t.Fatalf("after the lock was free the service did not collect: %v", rt.policyErr)
	}
}

// TestRestoreFilesInEitherOrderResumes: after a re-check blocked the service
// because the credential file was damaged, both files are put back from the
// backup, in either order, and the service goes on by itself.
func TestRestoreFilesInEitherOrderResumes(t *testing.T) {
	for _, keyFirst := range []bool{false, true} {
		f, clk, rt, log := fullModeRuntime(t)
		runUntilTheEnd(t, rt)
		waitSleepers(t, clk, 3)
		cf, kf := filepath.Join(f.dir, credential.DefaultFile), filepath.Join(f.dir, credential.DefaultKeyFile)
		oc, _ := os.ReadFile(cf) //nolint:gosec // G304: a path under the test directory
		ok, _ := os.ReadFile(kf) //nolint:gosec // G304: a path under the test directory
		_ = os.WriteFile(cf, []byte("x"), 0o600)
		_ = os.Remove(kf)
		clk.Advance(time.Hour)
		waitSleepers(t, clk, 3)
		rt.idle()
		b1 := rt.status()
		put := func(k bool) {
			if k {
				_ = os.WriteFile(kf, ok, 0o600) //nolint:gosec // G703: a path under the test directory
			} else {
				_ = os.WriteFile(cf, oc, 0o600) //nolint:gosec // G703: a path under the test directory
			}
		}
		put(keyFirst)
		clk.Advance(time.Minute)
		waitSleepers(t, clk, 3)
		rt.idle()
		b2 := rt.status()
		put(!keyFirst)
		clk.Advance(time.Minute)
		waitSleepers(t, clk, 3)
		rt.idle()
		b3 := rt.status()
		last := b3.CT.LastPoll
		clk.Advance(time.Hour)
		waitSleepers(t, clk, 3)
		time.Sleep(200 * time.Millisecond)
		t.Logf("keyFirst=%v: %q %q %q, CT polled again=%v resumed=%v", keyFirst, b1.Blocked, b2.Blocked, b3.Blocked,
			rt.status().CT.LastPoll.After(last), strings.Contains(log.String(), modeResumedMessage))
		if b1.Blocked != blockedByMode || b2.Blocked != blockedByMode {
			t.Errorf("keyFirst=%v: not blocked while one file was missing: %q %q", keyFirst, b1.Blocked, b2.Blocked)
		}
		if b3.Blocked != "" {
			t.Errorf("keyFirst=%v: still blocked after both files are right: %q", keyFirst, b3.Blocked)
		}
		if !strings.Contains(log.String(), modeResumedMessage) {
			t.Errorf("keyFirst=%v: the resume was not logged", keyFirst)
		}
		if !rt.status().CT.LastPoll.After(last) {
			t.Errorf("keyFirst=%v: CT was not polled again after the resume", keyFirst)
		}
	}
}
