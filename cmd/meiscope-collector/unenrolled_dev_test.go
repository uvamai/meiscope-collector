//go:build devcredentials

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/adapter"
	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/retry"
	"github.com/uvamai/meiscope-collector/internal/submit"
	"github.com/uvamai/meiscope-collector/internal/submit/submittest"
)

// The tests in this file submit to a fake core from a host with no identity
// in the state directory. Only development builds (-tags devcredentials) do
// that; release builds refuse (unenrolled_release_test.go).

// TestRunWithoutIdentityWarnsInADevelopmentBuild: run with a scope file and
// MEISCOPE_CORE_URL but no identity starts in a development build and says,
// once, that the core is not reached over mTLS with a pinned CA.
func TestRunWithoutIdentityWarnsInADevelopmentBuild(t *testing.T) {
	core := enroltest.NewCore(t)
	f := newProbeFixture(t) // no scope file is written: nothing is probed
	env := f.env(map[string]string{
		envStateDir: t.TempDir(), "MEISCOPE_CORE_URL": core.URL, "MEISCOPE_HEALTH_ADDR": "127.0.0.1:0", "MEISCOPE_LOG_FORMAT": "text",
	})
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	var out, errb bytes.Buffer
	if err := runCmd(ctx, nil, &out, &errb, env); err != nil {
		t.Fatalf("%v\n%s", err, errb.String())
	}
	if strings.Count(errb.String(), notEnrolledWarning) != 1 || !strings.Contains(errb.String(), "development build") {
		t.Fatalf("warning:\n%s", errb.String())
	}
}

// TestStandaloneCommandsWithoutIdentitySayTheCoreIsNotPinned: with no
// identity in the state directory both commands submit in a development
// build and say, once, that the core is not reached over mTLS with a pinned
// CA.
func TestStandaloneCommandsWithoutIdentitySayTheCoreIsNotPinned(t *testing.T) {
	core, err := submittest.NewProposedCore()
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	core.SetDomains("owned.example")
	cs, _ := fakeCTServices(t)
	env := map[string]string{
		envStateDir: t.TempDir(), "MEISCOPE_CORE_URL": core.URL, "MEISCOPE_LOG_FORMAT": "text",
		"MEISCOPE_CT_CERTSPOTTER_URL": cs.URL, "MEISCOPE_CT_CRTSH_FALLBACK": "false",
	}
	var out, errb bytes.Buffer
	if err := ctPollCmd(context.Background(), nil, &out, &errb, envOf(env), testDeps(core.Client())); err != nil {
		t.Fatalf("%v\n%s", err, errb.String())
	}
	if len(core.Batches()) != 1 || strings.Count(errb.String(), notEnrolledWarning) != 1 {
		t.Fatalf("ct-poll: %d batches\n%s", len(core.Batches()), errb.String())
	}

	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pemCert(core.Certificate().Raw), 0o600); err != nil {
		t.Fatal(err)
	}
	env["MEISCOPE_CA_BUNDLE"], env["MEISCOPE_FEATURE_LOCAL_STORE_V1"] = ca, "true"
	out.Reset()
	errb.Reset()
	if err := adapterCmd(context.Background(), []string{"run", "--config", writeConfig(t)}, &out, &errb, envOf(env), adapterTestDeps(nil)); err != nil {
		t.Fatalf("%v\n%s", err, errb.String())
	}
	if len(core.Batches()) < 2 || strings.Count(errb.String(), notEnrolledWarning) != 1 {
		t.Fatalf("adapter run: %d batches\n%s", len(core.Batches()), errb.String())
	}
}

// TestAdapterRunBuffersWhileCoreIsDownAndReplays runs the command twice: the
// core is down during the first run (observations stay in the buffer), up
// during the second (they arrive, once).
func TestAdapterRunBuffersWhileCoreIsDownAndReplays(t *testing.T) {
	core, err := submittest.NewProposedCore()
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pemCert(core.Certificate().Raw), 0o600); err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	state := t.TempDir()
	env := map[string]string{
		"MEISCOPE_CORE_URL":               core.URL,
		"MEISCOPE_CA_BUNDLE":              ca,
		"MEISCOPE_BUFFER_DIR":             filepath.Join(state, "buffer"),
		"MEISCOPE_ADAPTER_STATE_FILE":     filepath.Join(state, "cursors.json"),
		"MEISCOPE_LOG_FORMAT":             "text",
		"MEISCOPE_FEATURE_LOCAL_STORE_V1": "true",
	}
	deps := adapterTestDeps(staticCreds{"buffer_key": key})
	cfg := writeConfig(t)

	failures := make([]int, 40)
	for i := range failures {
		failures[i] = http.StatusServiceUnavailable
	}
	core.FailNext(failures...)
	var out, errb bytes.Buffer
	if err := adapterCmd(context.Background(), []string{"run", "--config", cfg}, &out, &errb, envOf(env), deps); err == nil {
		t.Fatal("run succeeded while the core was down")
	}
	if len(core.Batches()) != 0 {
		t.Fatal("batches reached a failing core")
	}
	if !strings.Contains(errb.String(), "buffer_depth=125") {
		t.Fatalf("heartbeat does not report the buffer depth:\n%s", errb.String())
	}
	if _, err := os.Stat(filepath.Join(state, "cursors.json")); err != nil {
		t.Fatalf("cursor not saved after the observations were buffered: %v", err)
	}

	core.FailNext() // the queued failures are consumed or cleared by the next request; reset by draining
	errb.Reset()
	drain(core)
	if err := adapterCmd(context.Background(), []string{"run", "--config", cfg}, &out, &errb, envOf(env), deps); err != nil {
		t.Fatalf("%v\n%s", err, errb.String())
	}
	total := 0
	for _, raw := range core.Batches() {
		total += strings.Count(string(raw), `"method":"adapter"`)
	}
	if total != 125 || len(core.Rejected()) != 0 {
		t.Fatalf("core holds %d observations (want 125 exactly once), rejected %v", total, core.Rejected())
	}
	if !strings.Contains(errb.String(), "buffer_depth=0") {
		t.Fatalf("heartbeat after recovery:\n%s", errb.String())
	}
	// The unchanged outputs are not read again: nothing new is submitted.
	errb.Reset()
	if err := adapterCmd(context.Background(), []string{"run", "--config", cfg}, &out, &errb, envOf(env), deps); err != nil {
		t.Fatal(err)
	}
	if n := len(core.Batches()); n != 1 {
		t.Fatalf("third run changed the batch count to %d", n)
	}
}

// drain consumes any forced failures left in the fake core.
func drain(core *submittest.Core) {
	cl, _ := submit.New(core.URL, core.Client(), privacy.Full(), submit.WithRetry(submitNoRetry))
	for i := 0; i < 50; i++ {
		_, err := cl.OwnedDomains(context.Background())
		if err == nil {
			return
		}
	}
}

func TestBufferKeyProblemsNameNoValue(t *testing.T) {
	core, _ := submittest.NewProposedCore()
	defer core.Close()
	env := map[string]string{"MEISCOPE_CORE_URL": core.URL, "MEISCOPE_BUFFER_DIR": t.TempDir(), "MEISCOPE_LOG_FORMAT": "text"}
	cfg := writeConfig(t)
	var out, errb bytes.Buffer
	for name, creds := range map[string]staticCreds{"missing": {}, "short": {"buffer_key": "c2VjcmV0LXNob3J0LXZhbHVl"}, "not base64": {"buffer_key": "!!secret-key-material!!"}} {
		err := adapterCmd(context.Background(), []string{"run", "--config", cfg}, &out, &errb, envOf(env), adapterTestDeps(creds))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		for _, leak := range []string{"secret-key-material", "c2VjcmV0LXNob3J0LXZhbHVl", "secret-short-value"} {
			if strings.Contains(err.Error(), leak) || strings.Contains(errb.String(), leak) {
				t.Errorf("%s: key material in output", name)
			}
		}
	}
}

// TestAdapterRunSubmitsDirectlyWithoutABuffer covers the no-buffer path.
func TestAdapterRunSubmitsDirectlyWithoutABuffer(t *testing.T) {
	core, err := submittest.NewProposedCore()
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pemCert(core.Certificate().Raw), 0o600); err != nil {
		t.Fatal(err)
	}
	env := envOf(map[string]string{
		"MEISCOPE_CORE_URL": core.URL, "MEISCOPE_CA_BUNDLE": ca, "MEISCOPE_LOG_FORMAT": "text",
		"MEISCOPE_ADAPTER_STATE_FILE": filepath.Join(t.TempDir(), "cursors.json"), "MEISCOPE_FEATURE_LOCAL_STORE_V1": "true",
	})
	var out, errb bytes.Buffer
	if err := adapterCmd(context.Background(), []string{"run", "--config", writeConfig(t)}, &out, &errb, env, adapterTestDeps(nil)); err != nil {
		t.Fatalf("%v\n%s", err, errb.String())
	}
	if !strings.Contains(errb.String(), "MEISCOPE_BUFFER_DIR is not set") || len(core.Batches()) == 0 {
		t.Fatalf("direct submission: batches %d\n%s", len(core.Batches()), errb.String())
	}
	var total int
	for _, b := range core.Batches() {
		var batch struct {
			Observations []json.RawMessage `json:"observations"`
		}
		_ = json.Unmarshal(b, &batch)
		total += len(batch.Observations)
	}
	if total != 125 {
		t.Fatalf("%d observations, want 125", total)
	}
	// An unknown adapter name or instance fails clearly.
	if err := adapterCmd(context.Background(), []string{"run", "--config", writeConfig(t), "nope"}, &out, &errb, env, adapterTestDeps(nil)); err == nil {
		t.Fatal("unknown instance accepted")
	}
	_ = adapter.Names()
}

func TestCTPollSubmitsAndSavesProgress(t *testing.T) {
	cs, _ := fakeCTServices(t)
	core, err := submittest.NewCore()
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	// The owned domains come from the core; MEISCOPE_CT_DOMAINS is then
	// ignored (with a warning).
	core.SetDomains("owned.example")
	state := filepath.Join(t.TempDir(), "ct-state.json")
	env := map[string]string{
		"MEISCOPE_CORE_URL":           core.URL,
		"MEISCOPE_CT_DOMAINS":         "example.org",
		"MEISCOPE_CT_CERTSPOTTER_URL": cs.URL,
		"MEISCOPE_CT_CRTSH_FALLBACK":  "false",
		"MEISCOPE_CT_STATE_FILE":      state,
	}
	getenv := func(k string) string { return env[k] }
	for i := 0; i < 2; i++ {
		var out, errb bytes.Buffer
		if err := ctPollCmd(context.Background(), nil, &out, &errb, getenv, testDeps(core.Client())); err != nil {
			t.Fatalf("run %d: %v\n%s", i, err, errb.String())
		}
		if !strings.Contains(errb.String(), "MEISCOPE_CT_DOMAINS is ignored") {
			t.Fatalf("run %d: expected a warning, got %s", i, errb.String())
		}
	}
	// The second run finds nothing new (state saved), so one batch only.
	if n := len(core.Batches()); n != 1 || len(core.Errors()) != 0 || len(core.Rejected()) != 0 {
		t.Fatalf("%d batches, errors %v, rejected %v", n, core.Errors(), core.Rejected())
	}
	var batch submit.ObservationBatch
	if err := json.Unmarshal(core.Batches()[0], &batch); err != nil || len(batch.Observations) != 4 {
		t.Fatalf("batch of %d, %v", len(batch.Observations), err)
	}
	for _, o := range batch.Observations {
		if o.Target.Kind != submit.KindCTLog || o.Target.Host != "127.0.0.1" || o.CTEntry == nil || o.CTEntry.Source != submit.CTSourceCertSpotter {
			t.Fatalf("observation %+v", o)
		}
	}
	b, err := os.ReadFile(filepath.Clean(state))
	if err != nil || !strings.Contains(string(b), `"owned.example": "17495069787"`) {
		t.Fatalf("state %s, %v", b, err)
	}
}

// TestCTPollOwnedDomainsFromCore: without MEISCOPE_CT_DOMAINS the domains
// come from the core; a failure to read them fails the poll and saves no
// progress; an empty list polls nothing.
func TestCTPollOwnedDomainsFromCore(t *testing.T) {
	cs, _ := fakeCTServices(t)
	core, err := submittest.NewCore()
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	state := filepath.Join(t.TempDir(), "ct-state.json")
	env := map[string]string{
		"MEISCOPE_CORE_URL":           core.URL,
		"MEISCOPE_CT_CERTSPOTTER_URL": cs.URL,
		"MEISCOPE_CT_CRTSH_FALLBACK":  "false",
		"MEISCOPE_CT_STATE_FILE":      state,
	}
	getenv := func(k string) string { return env[k] }
	run := func() (string, error) {
		var out, errb bytes.Buffer
		err := ctPollCmd(context.Background(), nil, &out, &errb, getenv, testDeps(core.Client()))
		return errb.String(), err
	}

	core.FailNext(http.StatusUnauthorized)
	if _, err := run(); err == nil || !strings.Contains(err.Error(), "owned domains") {
		t.Fatalf("want an owned-domains error, got %v", err)
	}
	if _, err := os.Stat(state); err == nil {
		t.Fatal("no progress may be saved when the domains could not be read")
	}

	if logs, err := run(); err != nil || !strings.Contains(logs, "no owned domains") || len(core.Batches()) != 0 {
		t.Fatalf("empty list: %v, %d batches\n%s", err, len(core.Batches()), logs)
	}

	core.SetDomains("owned.example", "localhost") // a single label cannot be queried and is skipped
	logs, err := run()
	if err != nil || len(core.Batches()) != 1 || !strings.Contains(logs, "owned domain skipped") {
		t.Fatalf("%v, %d batches\n%s", err, len(core.Batches()), logs)
	}
}

func pemCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

var submitNoRetry = retry.Policy{Attempts: 0}
