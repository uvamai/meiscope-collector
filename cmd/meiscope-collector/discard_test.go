package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/adapter"
	"github.com/uvamai/meiscope-collector/internal/buffer"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// TestWhatWaitsAfterAChange: observations wait because the core is down, then the
// key is rotated or the mode ends. The next run drops them and reads everything
// again: the core gets each observation once, in the present form only. The same
// when a run that dropped them ends at once and the key of before comes back.
func TestWhatWaitsAfterAChange(t *testing.T) {
	const each = 125 // observations of writeConfig
	for name, c := range map[string]struct {
		args      []string
		mode      string
		andReturn bool
	}{
		"rotate":               {[]string{"rotate", newNames}, modeMetadataOnly, false},
		"disable":              {[]string{"disable", clearNames}, "", false},
		"there and back again": {[]string{"rotate", newNames}, modeMetadataOnly, true},
	} {
		t.Run(name, func(t *testing.T) {
			offerMode(t)
			f := newSubmitFixture(t)
			dir := f.env[envStateDir]
			key, _ := setUpMode(t, dir)
			state := t.TempDir()
			env := map[string]string{
				"MEISCOPE_BUFFER_DIR":         filepath.Join(state, "buffer"),
				"MEISCOPE_ADAPTER_STATE_FILE": filepath.Join(state, "cursors.json"),
				envPrivacyMode:                modeMetadataOnly,
			}
			creds := staticCreds{DefaultBufferKeyRef: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))}
			deps, cfg := adapterTestDeps(creds), writeConfig(t)
			run := func() (string, error) {
				var out, errb bytes.Buffer
				err := adapterCmd(context.Background(), []string{"run", "--config", cfg}, &out, &errb, f.adapterEnv(env), deps)
				return errb.String(), err
			}
			f.core.Fail(submit.ObservationsPath, http.StatusServiceUnavailable)
			if log, err := run(); err == nil || !strings.Contains(log, "buffer_depth=125") {
				t.Fatalf("the core is down: %v\n%s", err, log)
			}
			f.core.Fail(submit.ObservationsPath, 0)

			if _, err := privacyRun(t, map[string]string{envStateDir: dir}, nil, c.args...); err != nil {
				t.Fatal(err)
			}
			env[envPrivacyMode] = c.mode
			want := storedKey(t, dir).ID()
			if c.andReturn {
				// The source cannot be read, so this run ends without a new cursor.
				good := cfg
				cfg = filepath.Join(state, "adapters.json")
				source := filepath.Join(state, "direct-meiscope_certificates_posix.json")
				config, err := json.Marshal([]adapter.Config{{Name: "osq", Adapter: "osquery", Settings: map[string]string{"mode": "direct", "host": "app01.example.test", "files": source}}})
				if err := errors.Join(err, os.WriteFile(source, []byte("no JSON"), 0o600), os.WriteFile(cfg, config, 0o600)); err != nil {
					t.Fatal(err)
				}
				if log, err := run(); err == nil || !strings.Contains(log, buffer.DiscardedMessage) || len(f.core.Submit.Batches()) != 0 {
					t.Fatalf("the run in between: %v\n%s", err, log)
				}
				cfg = good
				setMark(t, dir, key.ID())
				storeHostnameKey(t, dir, key.Text())
				want = key.ID()
			}
			log, err := run()
			if err != nil {
				t.Fatalf("%v\n%s", err, log)
			}
			if strings.Contains(log, buffer.DiscardedMessage) == c.andReturn || !strings.Contains(log, "buffer_depth=0") {
				t.Errorf("log: %s", log)
			}
			mode := privacy.Full()
			if want != "" {
				if mode, err = privacy.MetadataOnly(storedKey(t, dir)); err != nil {
					t.Fatal(err)
				}
			}
			obs, _, err := mode.Apply([]submit.Observation{{
				ObservedAt: time.Now(), Method: submit.MethodAdapter, Outcome: submit.OutcomeReached,
				Target:  submit.Target{Kind: submit.KindFile, Host: "app01.example.test", Path: "/a"},
				Adapter: &submit.AdapterEvidence{Source: "osquery", File: &submit.FileDigest{SHA256: strings.Repeat("0a", 32)}},
			}})
			if err != nil || len(obs) != 1 {
				t.Fatalf("%v, %d observations", err, len(obs))
			}
			got := map[string]bool{}
			n := 0
			for _, raw := range f.core.Submit.Batches() {
				var batch struct {
					Observations []struct {
						Target struct {
							Host string `json:"host"`
						} `json:"target"`
					} `json:"observations"`
				}
				if err := json.Unmarshal(raw, &batch); err != nil {
					t.Fatal(err)
				}
				for _, o := range batch.Observations {
					n++
					got[o.Target.Host] = true
				}
			}
			if n != each || len(got) != 1 || !got[obs[0].Target.Host] || got["app01.example.test"] != (want == "") {
				t.Errorf("%d observations, want %d; hosts %v, want %s", n, each, got, obs[0].Target.Host)
			}
			if _, err := identity.Load(dir); err != nil {
				t.Error(err)
			}
		})
	}
}

// ownerIn is the owner of the buffer of the collector in dir.
func ownerIn(t *testing.T, dir string) string {
	t.Helper()
	if there, err := identity.Exists(dir); err != nil || !there {
		return ""
	}
	store, err := identity.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return bufferOwner(store)
}

// sent counts the observations that the core of f has.
func (f *enrolledFixture) sent(t *testing.T) (n int) {
	t.Helper()
	for _, raw := range f.core.Submit.Batches() {
		var b struct{ Observations []json.RawMessage }
		if err := json.Unmarshal(raw, &b); err != nil {
			t.Fatal(err)
		}
		n += len(b.Observations)
	}
	return n
}

// hookedCreds calls hook when the key of the buffer is asked for the first time.
type hookedCreds struct {
	staticCreds
	hook func()
}

func (h *hookedCreds) Get(ctx context.Context, ref string) (credential.Secret, error) {
	if hook := h.hook; ref == DefaultBufferKeyRef && hook != nil {
		h.hook = nil
		hook()
	}
	return h.staticCreds.Get(ctx, ref)
}

// TestAnotherRunJustBefore: another run ends just before this one has the buffer.
// What that one has read is not read and sent again.
func TestAnotherRunJustBefore(t *testing.T) {
	f := newSubmitFixture(t)
	state := t.TempDir()
	env := f.adapterEnv(map[string]string{"MEISCOPE_BUFFER_DIR": filepath.Join(state, "buffer"), "MEISCOPE_ADAPTER_STATE_FILE": filepath.Join(state, "cursors.json")})
	creds := &hookedCreds{staticCreds: staticCreds{DefaultBufferKeyRef: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))}}
	deps, cfg := adapterTestDeps(creds.staticCreds), writeConfig(t)
	deps.creds = func(func(string) string) (credential.Source, error) { return creds, nil }
	runs := 0
	run := func() {
		runs++
		var out, errb bytes.Buffer
		if err := adapterCmd(context.Background(), []string{"run", "--config", cfg}, &out, &errb, env, deps); err != nil {
			t.Errorf("%v\n%s", err, errb.String())
		}
	}
	creds.hook = run
	run()
	if n := f.sent(t); n != 125 || runs != 2 {
		t.Errorf("%d observations after %d runs, want 125", n, runs)
	}
}

// TestTheBufferOfAnotherCollector: a second collector uses the directory of the
// first by mistake, with cursors of its own. It is refused, and changes nothing of
// what waits for the first, whatever the modes are.
func TestTheBufferOfAnotherCollector(t *testing.T) {
	for _, modes := range [][2]string{{modeMetadataOnly, ""}, {"", ""}, {modeMetadataOnly, modeMetadataOnly}} {
		t.Run(modes[0]+" and "+modes[1], func(t *testing.T) {
			offerMode(t)
			state := t.TempDir()
			deps := adapterTestDeps(staticCreds{DefaultBufferKeyRef: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))})
			cfg := writeConfig(t)
			run := func(f *enrolledFixture, cursors, mode string) error {
				var out, errb bytes.Buffer
				return adapterCmd(context.Background(), []string{"run", "--config", cfg}, &out, &errb, f.adapterEnv(map[string]string{
					"MEISCOPE_BUFFER_DIR": filepath.Join(state, "buffer"), "MEISCOPE_ADAPTER_STATE_FILE": filepath.Join(state, cursors), envPrivacyMode: mode,
				}), deps)
			}
			one, two := newSubmitFixture(t), newSubmitFixture(t)
			for i, f := range []*enrolledFixture{one, two} {
				if modes[i] != "" {
					setUpMode(t, f.dir)
				}
			}
			one.core.Fail(submit.ObservationsPath, http.StatusServiceUnavailable)
			if err := run(one, "one.json", modes[0]); err == nil {
				t.Fatal("the core is down")
			}
			one.core.Fail(submit.ObservationsPath, 0)
			if err := run(two, "two.json", modes[1]); !errors.Is(err, buffer.ErrOtherOwner) || two.sent(t) != 0 {
				t.Errorf("the second collector: %v, %d sent", err, two.sent(t))
			}
			if err := run(one, "one.json", modes[0]); err != nil || one.sent(t) != 125 {
				t.Errorf("the first collector: %v, %d sent, want 125", err, one.sent(t))
			}
		})
	}
}

// TestWhoOwnsTheBuffer: at the same core the id of the collector counts, and not how
// the address of the core is written. In TestTheBufferOfAnotherCollector the ids are
// the same and the cores are not.
func TestWhoOwnsTheBuffer(t *testing.T) {
	const id, core = `("collector_id": ")[^"]*"`, `("core_url": "[^"]*)"`
	for name, c := range map[string]struct {
		field, with string
		same        bool
	}{
		"another id at the same core":     {id, `${1}11111111-2222-4333-8444-555555555555"`, false},
		"the same core, written with a /": {core, `${1}/"`, true},
	} {
		t.Run(name, func(t *testing.T) {
			state := t.TempDir()
			deps := adapterTestDeps(staticCreds{DefaultBufferKeyRef: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))})
			cfg, f := writeConfig(t), newSubmitFixture(t)
			run := func() error {
				var out, errb bytes.Buffer
				return adapterCmd(context.Background(), []string{"run", "--config", cfg}, &out, &errb, f.adapterEnv(map[string]string{
					"MEISCOPE_BUFFER_DIR": filepath.Join(state, "buffer"), "MEISCOPE_ADAPTER_STATE_FILE": filepath.Join(state, "cursors.json"),
				}), deps)
			}
			f.core.Fail(submit.ObservationsPath, http.StatusServiceUnavailable)
			if run() == nil {
				t.Fatal("the core is down")
			}
			f.core.Fail(submit.ObservationsPath, 0)
			file := filepath.Join(f.dir, "identity.json")
			raw, err := os.ReadFile(file) //nolint:gosec // a file of the test
			if err != nil {
				t.Fatal(err)
			}
			changed := regexp.MustCompile(c.field).ReplaceAll(raw, []byte(c.with))
			if bytes.Equal(raw, changed) {
				t.Fatal("the identity was not changed")
			}
			if err := os.WriteFile(file, changed, 0o600); err != nil { //nolint:gosec // a file of the test
				t.Fatal(err)
			}
			err = run()
			if want := map[bool]int{true: 125}[c.same]; errors.Is(err, buffer.ErrOtherOwner) == c.same || c.same && err != nil || f.sent(t) != want {
				t.Errorf("%v, %d sent, want %d", err, f.sent(t), want)
			}
		})
	}
}
