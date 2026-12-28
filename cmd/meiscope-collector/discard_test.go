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
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/adapter"
	"github.com/uvamai/meiscope-collector/internal/buffer"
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
