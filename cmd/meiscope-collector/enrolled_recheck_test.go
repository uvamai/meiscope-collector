package main

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// The shipped build (mode not offered). Blocked at the start; then the
// credential file is moved away or repaired while the service runs. A service
// that starts blocked must stay blocked until it is restarted.
func TestSentinelBlockedServiceStartsToSend(t *testing.T) {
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
			func(t *testing.T, dir string) { _ = os.Remove(filepath.Join(dir, credential.DefaultFile)) },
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
		})
	}
}

// Both files are put back from a backup, as the message advises, the credential
// file first, and the minute ends between the two copies.
func TestSentinelRestoreInTwoSteps(t *testing.T) {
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
		b, _ := os.ReadFile(filepath.Join(other, n))
		if err := os.WriteFile(filepath.Join(f.dir, n), b, 0o600); err != nil {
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
