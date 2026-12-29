package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/adapter"
	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// The tests in this file are the submit-path tests of
// unenrolled_dev_test.go on an enrolled host: the commands reach the core as
// the shipped binary does, with the collector certificate over the pinned
// connection, so they run in the release tag set too. The development-build originals stay where they are.

// newSubmitFixture is an enrolled host. Its fake core checks every batch
// against the vendored contract (the originals use the proposed 0.5.0 one).
func newSubmitFixture(t *testing.T) *enrolledFixture {
	t.Helper()
	return newEnrolledFixture(t, clock.NewFake(time.Now().Truncate(time.Second)), 0)
}

// adapterEnv is the environment of an adapter run on the enrolled host.
func (f *enrolledFixture) adapterEnv(extra map[string]string) func(string) string {
	all := map[string]string{
		envStateDir: f.dir, "MEISCOPE_CORE_URL": f.core.URL, "MEISCOPE_LOG_FORMAT": "text", "MEISCOPE_FEATURE_LOCAL_STORE_V1": "true",
	}
	for k, v := range extra {
		all[k] = v
	}
	return envOf(all)
}

// ctEnv is the environment of a ct-poll on the enrolled host.
func (f *enrolledFixture) ctEnv(t *testing.T, extra map[string]string) func(string) string {
	t.Helper()
	cs, _ := fakeCTServices(t)
	all := map[string]string{
		envStateDir: f.dir, "MEISCOPE_CORE_URL": f.core.URL, "MEISCOPE_LOG_FORMAT": "text",
		"MEISCOPE_CT_CERTSPOTTER_URL": cs.URL, "MEISCOPE_CT_CRTSH_FALLBACK": "false",
	}
	for k, v := range extra {
		all[k] = v
	}
	return envOf(all)
}

// TestEnrolledAdapterRunBuffersWhileCoreIsDownAndReplays runs the command
// twice on an enrolled host with MEISCOPE_BUFFER_DIR set: the core is down
// during the first run (observations stay in the buffer), up during the
// second (they arrive, once).
func TestEnrolledAdapterRunBuffersWhileCoreIsDownAndReplays(t *testing.T) {
	f := newSubmitFixture(t)
	core := f.core.Submit
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	state := t.TempDir()
	env := f.adapterEnv(map[string]string{
		"MEISCOPE_BUFFER_DIR":         filepath.Join(state, "buffer"),
		"MEISCOPE_ADAPTER_STATE_FILE": filepath.Join(state, "cursors.json"),
	})
	deps := adapterTestDeps(staticCreds{"buffer_key": key})
	cfg := writeConfig(t)

	f.core.Fail(submit.ObservationsPath, http.StatusServiceUnavailable)
	var out, errb bytes.Buffer
	if err := adapterCmd(context.Background(), []string{"run", "--config", cfg}, &out, &errb, env, deps); err == nil {
		t.Fatal("run succeeded while the core was down")
	}
	if len(core.Batches()) != 0 {
		t.Fatal("batches reached a failing core")
	}
	if f.core.Requests(submit.ObservationsPath) == 0 {
		t.Fatal("the core was never asked: the run failed for another reason")
	}
	if !strings.Contains(errb.String(), "buffer_depth=125") {
		t.Fatalf("heartbeat does not report the buffer depth:\n%s", errb.String())
	}
	if _, err := os.Stat(filepath.Join(state, "cursors.json")); err != nil {
		t.Fatalf("cursor not saved after the observations were buffered: %v", err)
	}

	f.core.Fail(submit.ObservationsPath, 0)
	errb.Reset()
	if err := adapterCmd(context.Background(), []string{"run", "--config", cfg}, &out, &errb, env, deps); err != nil {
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
	if err := adapterCmd(context.Background(), []string{"run", "--config", cfg}, &out, &errb, env, deps); err != nil {
		t.Fatal(err)
	}
	if n := len(core.Batches()); n != 1 {
		t.Fatalf("third run changed the batch count to %d", n)
	}
	// Every request, the refused ones included, presented the certificate.
	f.mTLSOnly(t, submit.ObservationsPath)
	if out.Len() != 0 || strings.Contains(errb.String(), notEnrolledWarning) {
		t.Fatalf("stdout %q, stderr:\n%s", out.String(), errb.String())
	}
}

func TestEnrolledBufferKeyProblemsNameNoValue(t *testing.T) {
	f := newSubmitFixture(t)
	env := f.adapterEnv(map[string]string{"MEISCOPE_BUFFER_DIR": t.TempDir()})
	cfg := writeConfig(t)
	var out, errb bytes.Buffer
	for name, creds := range map[string]staticCreds{"missing": {}, "short": {"buffer_key": "c2VjcmV0LXNob3J0LXZhbHVl"}, "not base64": {"buffer_key": "!!secret-key-material!!"}} {
		err := adapterCmd(context.Background(), []string{"run", "--config", cfg}, &out, &errb, env, adapterTestDeps(creds))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), "buffer key") {
			t.Errorf("%s: failed for another reason: %v", name, err)
		}
		for _, leak := range []string{"secret-key-material", "c2VjcmV0LXNob3J0LXZhbHVl", "secret-short-value"} {
			if strings.Contains(err.Error(), leak) || strings.Contains(errb.String(), leak) {
				t.Errorf("%s: key material in output", name)
			}
		}
	}
	if n := len(f.core.Submit.Batches()); n != 0 {
		t.Fatalf("%d batches submitted without a usable buffer key", n)
	}
}

// TestEnrolledAdapterRunSubmitsDirectlyWithoutABuffer covers the no-buffer
// path on an enrolled host.
func TestEnrolledAdapterRunSubmitsDirectlyWithoutABuffer(t *testing.T) {
	f := newSubmitFixture(t)
	core := f.core.Submit
	env := f.adapterEnv(map[string]string{"MEISCOPE_ADAPTER_STATE_FILE": filepath.Join(t.TempDir(), "cursors.json")})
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
	if total != 125 || len(core.Rejected()) != 0 || len(core.Errors()) != 0 {
		t.Fatalf("%d observations, want 125; rejected %v, errors %v", total, core.Rejected(), core.Errors())
	}
	f.mTLSOnly(t, submit.ObservationsPath)
	// An unknown adapter name or instance fails clearly.
	if err := adapterCmd(context.Background(), []string{"run", "--config", writeConfig(t), "nope"}, &out, &errb, env, adapterTestDeps(nil)); err == nil {
		t.Fatal("unknown instance accepted")
	}
}

func TestEnrolledCTPollSubmitsAndSavesProgress(t *testing.T) {
	f := newSubmitFixture(t)
	core := f.core.Submit
	// The owned domains come from the core; MEISCOPE_CT_DOMAINS is then
	// ignored (with a warning).
	core.SetDomains("owned.example")
	state := filepath.Join(t.TempDir(), "ct-state.json")
	getenv := f.ctEnv(t, map[string]string{"MEISCOPE_CT_DOMAINS": "example.org", "MEISCOPE_CT_STATE_FILE": state})
	for i := range 2 {
		var out, errb bytes.Buffer
		if err := ctPollCmd(context.Background(), nil, &out, &errb, getenv, testDeps(nil)); err != nil {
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
	f.mTLSOnly(t, submit.OwnedDomainsPath)
	f.mTLSOnly(t, submit.ObservationsPath)
}

// TestEnrolledCTPollOwnedDomainsFromCore: without MEISCOPE_CT_DOMAINS the
// domains come from the core; a failure to read them fails the poll and
// saves no progress; an empty list polls nothing.
func TestEnrolledCTPollOwnedDomainsFromCore(t *testing.T) {
	f := newSubmitFixture(t)
	core := f.core.Submit
	state := filepath.Join(t.TempDir(), "ct-state.json")
	getenv := f.ctEnv(t, map[string]string{"MEISCOPE_CT_STATE_FILE": state})
	run := func() (string, error) {
		var out, errb bytes.Buffer
		err := ctPollCmd(context.Background(), nil, &out, &errb, getenv, testDeps(nil))
		return errb.String(), err
	}

	f.core.FailNext(submit.OwnedDomainsPath, http.StatusUnauthorized)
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
	f.mTLSOnly(t, submit.OwnedDomainsPath)
}

// TestEnrolledCTPollDoesNotReadTheCABundle: on an enrolled host ct-poll
// trusts the core through the bundle pinned in the state directory only, as
// run does. MEISCOPE_CA_BUNDLE is for the first contact by "enrol"; a file
// the calling user cannot read (here: one that is not there) used to stop
// the command before any request.
func TestEnrolledCTPollDoesNotReadTheCABundle(t *testing.T) {
	f := newSubmitFixture(t)
	f.core.Submit.SetDomains("owned.example")
	getenv := f.ctEnv(t, map[string]string{
		"MEISCOPE_CA_BUNDLE":     filepath.Join(t.TempDir(), "unreadable", "core-ca.pem"),
		"MEISCOPE_CT_STATE_FILE": filepath.Join(t.TempDir(), "ct-state.json"),
	})
	var out, errb bytes.Buffer
	if err := ctPollCmd(context.Background(), nil, &out, &errb, getenv, testDeps(nil)); err != nil {
		t.Fatalf("an enrolled ct-poll stopped on MEISCOPE_CA_BUNDLE: %v\n%s", err, errb.String())
	}
	if n := len(f.core.Submit.Batches()); n != 1 {
		t.Fatalf("%d batches, want 1", n)
	}
	f.mTLSOnly(t, submit.OwnedDomainsPath)
	f.mTLSOnly(t, submit.ObservationsPath)
}

// TestEnrolledAdapterRunStopsWhenTheCoreRefusesIt: adapter run is a separate
// process and cannot see the service's refused state. When the core answers
// 401 (the collector was revoked or retired, or the service renewed the
// certificate since the command started) it stops: no further submission,
// not even with --every, an error that says so plainly, and the
// observations stay in the buffer for a later run.
func TestEnrolledAdapterRunStopsWhenTheCoreRefusesIt(t *testing.T) {
	f := newSubmitFixture(t)
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	state := t.TempDir()
	env := f.adapterEnv(map[string]string{
		"MEISCOPE_BUFFER_DIR":         filepath.Join(state, "buffer"),
		"MEISCOPE_ADAPTER_STATE_FILE": filepath.Join(state, "cursors.json"),
	})
	deps := adapterTestDeps(staticCreds{"buffer_key": key})
	cfg := writeConfig(t)

	f.core.Fail(submit.ObservationsPath, http.StatusUnauthorized)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var out, errb bytes.Buffer
	err := adapterCmd(ctx, []string{"run", "--config", cfg, "--every", "1h"}, &out, &errb, env, deps)
	if err == nil {
		t.Fatalf("adapter run --every went on while the core refused the collector (%d submissions)", f.core.Requests(submit.ObservationsPath))
	}
	if ctx.Err() != nil {
		t.Fatalf("adapter run stopped only at the test's deadline: %v", err)
	}
	for _, want := range []string{"HTTP 401", "the core refused this collector's certificate", "stay in the buffer"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not say %q", err, want)
		}
	}
	if n := f.core.Requests(submit.ObservationsPath); n != 1 {
		t.Errorf("%d submissions, want 1: nothing is sent after the first refusal", n)
	}
	if !strings.Contains(errb.String(), "buffer_depth=125") {
		t.Fatalf("the observations are not kept in the buffer:\n%s", errb.String())
	}

	// After recovery the next run sends what the buffer kept, once.
	f.core.Fail(submit.ObservationsPath, 0)
	errb.Reset()
	if err := adapterCmd(context.Background(), []string{"run", "--config", cfg}, &out, &errb, env, deps); err != nil {
		t.Fatalf("%v\n%s", err, errb.String())
	}
	total := 0
	for _, raw := range f.core.Submit.Batches() {
		total += strings.Count(string(raw), `"method":"adapter"`)
	}
	if total != 125 {
		t.Fatalf("core holds %d observations after recovery, want 125", total)
	}
}

// TestEnrolledAdapterRunWithoutABufferStopsAtTheFirstRefusal: with no
// buffer every instance submits directly; after the first 401 no other
// instance is run or submitted.
func TestEnrolledAdapterRunWithoutABufferStopsAtTheFirstRefusal(t *testing.T) {
	f := newSubmitFixture(t)
	env := f.adapterEnv(map[string]string{"MEISCOPE_ADAPTER_STATE_FILE": filepath.Join(t.TempDir(), "cursors.json")})
	// Two instances of the one in writeConfig.
	var insts []adapter.Config
	b, err := os.ReadFile(writeConfig(t))
	if err == nil {
		err = json.Unmarshal(b, &insts)
	}
	if err != nil || len(insts) != 1 {
		t.Fatalf("config: %v", err)
	}
	second := insts[0]
	second.Name = "osq-2"
	insts = append(insts, second)
	b, _ = json.Marshal(insts)
	cfg := filepath.Join(t.TempDir(), "adapters.json")
	if err := os.WriteFile(cfg, b, 0o600); err != nil {
		t.Fatal(err)
	}
	f.core.Fail(submit.ObservationsPath, http.StatusUnauthorized)
	var out, errb bytes.Buffer
	err = adapterCmd(context.Background(), []string{"run", "--config", cfg}, &out, &errb, env, adapterTestDeps(nil))
	if err == nil || !strings.Contains(err.Error(), "the core refused this collector's certificate") {
		t.Fatalf("error %v, want the refusal", err)
	}
	if strings.Contains(err.Error(), "stay in the buffer") {
		t.Errorf("error %q mentions a buffer that is not configured", err)
	}
	if n := f.core.Requests(submit.ObservationsPath); n != 1 {
		t.Errorf("%d submissions, want 1", n)
	}
}

// otherRefusals are the core's answers that say nothing about the
// certificate: only a 401 stops a command run with --every.
var otherRefusals = []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusServiceUnavailable}

// threeCycles is a clock that stops a command run with --every every at its
// third wait between two cycles, and counts those waits in n. Waits of
// another length (retries, politeness) are not cycles.
func threeCycles(every time.Duration, stop func()) *everyClock {
	return &everyClock{Fake: clock.NewFake(time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC)), every: every, wait: func(n int) {
		if n == 3 {
			stop()
		}
	}}
}

// TestEnrolledAdapterRunEveryGoesOnAfterOtherRefusals: only the core's 401
// stops adapter run --every; a 400 or 413 for a batch is that batch's
// problem, a 503 is the core's, and the next cycle tries again.
func TestEnrolledAdapterRunEveryGoesOnAfterOtherRefusals(t *testing.T) {
	for _, status := range otherRefusals {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			f := newSubmitFixture(t)
			env := f.adapterEnv(map[string]string{"MEISCOPE_ADAPTER_STATE_FILE": filepath.Join(t.TempDir(), "cursors.json")})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			clk := threeCycles(24*time.Hour, cancel)
			deps := adapterTestDeps(nil)
			deps.clk = clk
			f.core.Fail(submit.ObservationsPath, status)
			var out, errb bytes.Buffer
			if err := adapterCmd(ctx, []string{"run", "--config", writeConfig(t), "--every", "24h"}, &out, &errb, env, deps); err != nil {
				t.Fatalf("adapter run --every stopped after HTTP %d: %v", status, err)
			}
			if clk.n != 3 {
				t.Fatalf("%d cycles, want 3", clk.n)
			}
			if n := f.core.Requests(submit.ObservationsPath); n < 3 {
				t.Fatalf("%d submissions over 3 cycles", n)
			}
		})
	}
}

// TestEnrolledAdapterRunEveryAsksTheModeEachCycle: adapter run --every asks the
// core for its mode at the start of every cycle, so a clear collector that
// started on a bad first answer (metadata_only here) recovers once the core is
// full again, and a metadata_only cycle does not read the adapters.
func TestEnrolledAdapterRunEveryAsksTheModeEachCycle(t *testing.T) {
	f := newSubmitFixture(t)
	env := f.adapterEnv(map[string]string{"MEISCOPE_ADAPTER_STATE_FILE": filepath.Join(t.TempDir(), "cursors.json")})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	clk := &everyClock{Fake: clock.NewFake(time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC)), every: 24 * time.Hour, wait: func(n int) {
		if n == 1 {
			f.core.SetDataMode("full") // the tenant returns to full after the first cycle
		}
		if n == 3 {
			cancel()
		}
	}}
	deps := adapterTestDeps(nil)
	deps.clk = clk
	f.core.SetDataMode("metadata_only") // the bad first answer
	var out, errb bytes.Buffer
	if err := adapterCmd(ctx, []string{"run", "--config", writeConfig(t), "--every", "24h"}, &out, &errb, env, deps); err != nil {
		t.Fatalf("adapter run --every stopped: %v\n%s", err, errb.String())
	}
	if clk.n != 3 {
		t.Fatalf("%d cycles, want 3", clk.n)
	}
	// The mode is asked at the start of every cycle, not once before the loop.
	if n := f.core.Requests(submit.OwnedDomainsPath); n != 3 {
		t.Fatalf("%d owned-domain requests over 3 cycles, want 3", n)
	}
	// The metadata_only cycle reads no adapter and sends nothing; the first full
	// cycle collects (the second full cycle finds the cursor already advanced
	// and sends nothing more).
	if n := f.core.Requests(submit.ObservationsPath); n != 1 {
		t.Fatalf("%d submissions over 3 cycles, want 1", n)
	}
}

// TestEnrolledAdapterRunSkipsTheAdaptersOnMetadataOnly: a clear collector does
// not read its adapters while the core reports metadata_only; the cycle ends
// with the metadata-only message, not with a submission.
func TestEnrolledAdapterRunSkipsTheAdaptersOnMetadataOnly(t *testing.T) {
	f := newSubmitFixture(t)
	env := f.adapterEnv(map[string]string{"MEISCOPE_ADAPTER_STATE_FILE": filepath.Join(t.TempDir(), "cursors.json")})
	deps := adapterTestDeps(nil)
	f.core.SetDataMode("metadata_only")
	var out, errb bytes.Buffer
	err := adapterCmd(context.Background(), []string{"run", "--config", writeConfig(t)}, &out, &errb, env, deps)
	if err == nil || !strings.Contains(err.Error(), modeMetadataOnlyMessage) {
		t.Fatalf("run: %v\n%s", err, errb.String())
	}
	if strings.Contains(errb.String(), "adapter run") {
		t.Fatalf("the adapters were read on metadata_only:\n%s", errb.String())
	}
	if n := f.core.Requests(submit.ObservationsPath); n != 0 {
		t.Fatalf("%d submissions on metadata_only", n)
	}
}

// TestEnrolledCTPollEveryGoesOnAfterOtherRefusals: as for adapter run, only
// a 401 stops ct-poll --every, whichever of its two calls to the core is
// answered otherwise.
func TestEnrolledCTPollEveryGoesOnAfterOtherRefusals(t *testing.T) {
	for _, path := range []string{submit.OwnedDomainsPath, submit.ObservationsPath} {
		for _, status := range otherRefusals {
			t.Run(path+" "+strconv.Itoa(status), func(t *testing.T) {
				f := newSubmitFixture(t)
				f.core.Submit.SetDomains("owned.example")
				state := filepath.Join(t.TempDir(), "ct-state.json")
				getenv := f.ctEnv(t, map[string]string{"MEISCOPE_CT_STATE_FILE": state})
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				clk := threeCycles(24*time.Hour, cancel)
				deps := testDeps(nil)
				deps.clk = clk
				f.core.Fail(path, status)
				var out, errb bytes.Buffer
				if err := ctPollCmd(ctx, []string{"--every", "24h"}, &out, &errb, getenv, deps); err != nil {
					t.Fatalf("ct-poll --every stopped after HTTP %d: %v", status, err)
				}
				if clk.n != 3 {
					t.Fatalf("%d cycles, want 3", clk.n)
				}
				if n := f.core.Requests(path); n < 3 {
					t.Fatalf("%d requests on %s over 3 cycles", n, path)
				}
				if n := strings.Count(errb.String(), "CT poll failed; retrying next cycle"); n != 3 {
					t.Fatalf("%d failed polls logged, want 3:\n%s", n, errb.String())
				}
				if _, err := os.Stat(state); err == nil {
					t.Fatal("CT progress was saved although nothing was accepted")
				}
			})
		}
	}
}

// TestEnrolledCTPollStopsWhenTheCoreRefusesIt: ct-poll, like adapter run, is
// a separate process that cannot see the service's refused state. At the
// core's first 401, for the owned domains or for the submission, it stops,
// also with --every: non-zero, an honest error, nothing more sent and no
// progress saved.
func TestEnrolledCTPollStopsWhenTheCoreRefusesIt(t *testing.T) {
	for _, path := range []string{submit.OwnedDomainsPath, submit.ObservationsPath} {
		t.Run(path, func(t *testing.T) {
			f := newSubmitFixture(t)
			f.core.Submit.SetDomains("owned.example")
			state := filepath.Join(t.TempDir(), "ct-state.json")
			getenv := f.ctEnv(t, map[string]string{"MEISCOPE_CT_STATE_FILE": state})
			f.core.Fail(path, http.StatusUnauthorized)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var out, errb bytes.Buffer
			err := ctPollCmd(ctx, []string{"--every", "1h"}, &out, &errb, getenv, testDeps(nil))
			if err == nil {
				t.Fatalf("ct-poll --every went on while the core refused the collector (%d owned-domain requests)", f.core.Requests(submit.OwnedDomainsPath))
			}
			if ctx.Err() != nil {
				t.Fatalf("ct-poll stopped only at the test's deadline: %v", err)
			}
			for _, want := range []string{"HTTP 401", "the core refused this collector's certificate", "no CT progress was saved"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not say %q", err, want)
				}
			}
			if n := f.core.Requests(submit.OwnedDomainsPath); n != 1 {
				t.Errorf("%d owned-domain requests, want 1: nothing is asked after the first refusal", n)
			}
			if n, want := f.core.Requests(submit.ObservationsPath), map[string]int{submit.OwnedDomainsPath: 0, submit.ObservationsPath: 1}[path]; n != want {
				t.Errorf("%d submissions, want %d", n, want)
			}
			if _, err := os.Stat(state); err == nil {
				t.Error("CT progress was saved although nothing was sent")
			}
		})
	}
}

// everyClock is the fake clock of a command run with --every: each wait of
// the --every interval first calls wait with its number (1, 2, …).
type everyClock struct {
	*clock.Fake
	every time.Duration
	wait  func(n int)
	n     int
}

func (c *everyClock) Sleep(ctx context.Context, d time.Duration) error {
	if d == c.every {
		c.n++
		c.wait(c.n)
	}
	return c.Fake.Sleep(ctx, d)
}

// renewOnDisk renews the certificate as the service does: a new one, issued
// later, saved in the state directory.
func (f *enrolledFixture) renewOnDisk(t *testing.T) {
	t.Helper()
	rt := f.runtime(t, platform.Config{})
	clk := f.clk.(*clock.Fake)
	clk.Advance(rt.store.RenewAt().Sub(clk.Now()))
	if _, err := rt.renewer.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
}

const renewedSinceMessage = "the core refused the certificate this command started with; the service has renewed it since: going on with the renewed one"

// TestEnrolledAdapterRunEveryTakesTheServicesRenewal: a long-lived adapter
// run --every outlives a renewal by the service, and the core then refuses
// the certificate it started with. It reads the identity again and goes on
// with the renewed certificate. Without a renewal on disk it
// stops as before (TestEnrolledAdapterRunStopsWhenTheCoreRefusesIt).
func TestEnrolledAdapterRunEveryTakesTheServicesRenewal(t *testing.T) {
	f := newSubmitFixture(t)
	env := f.adapterEnv(map[string]string{"MEISCOPE_ADAPTER_STATE_FILE": filepath.Join(t.TempDir(), "cursors.json")})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	deps := adapterTestDeps(nil)
	deps.clk = &everyClock{Fake: f.clk.(*clock.Fake), every: 24 * time.Hour, wait: func(n int) {
		switch n {
		case 1: // the core was down; meanwhile the service renews and the core refuses the old certificate
			f.renewOnDisk(t)
			f.core.Fail(submit.ObservationsPath, 0)
			f.core.FailNext(submit.ObservationsPath, http.StatusUnauthorized)
		default:
			cancel()
		}
	}}
	f.core.Fail(submit.ObservationsPath, http.StatusServiceUnavailable)
	var out, errb bytes.Buffer
	if err := adapterCmd(ctx, []string{"run", "--config", writeConfig(t), "--every", "24h"}, &out, &errb, env, deps); err != nil {
		t.Fatalf("adapter run --every stopped: %v\n%s", err, errb.String())
	}
	if !strings.Contains(errb.String(), renewedSinceMessage) {
		t.Fatalf("the reload is not logged:\n%s", errb.String())
	}
	serials := f.core.SerialsFor(submit.ObservationsPath)
	if len(serials) < 3 || serials[len(serials)-1] == serials[0] || serials[len(serials)-2] != serials[0] {
		t.Fatalf("certificate serials of the submissions %q: want the old one up to the 401, the renewed one after it", serials)
	}
	total := 0
	for _, raw := range f.core.Submit.Batches() {
		total += strings.Count(string(raw), `"method":"adapter"`)
	}
	if total != 125 {
		t.Fatalf("core holds %d observations, want 125", total)
	}
}

// TestEnrolledCTPollEveryTakesTheServicesRenewal: as for adapter run, a
// ct-poll --every goes on with the service's renewal after a 401.
func TestEnrolledCTPollEveryTakesTheServicesRenewal(t *testing.T) {
	f := newSubmitFixture(t)
	f.core.Submit.SetDomains("owned.example")
	getenv := f.ctEnv(t, map[string]string{"MEISCOPE_CT_STATE_FILE": filepath.Join(t.TempDir(), "ct-state.json")})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	deps := testDeps(nil)
	deps.clk = &everyClock{Fake: f.clk.(*clock.Fake), every: 24 * time.Hour, wait: func(n int) {
		switch n {
		case 1:
			f.renewOnDisk(t)
			f.core.FailNext(submit.OwnedDomainsPath, http.StatusUnauthorized)
		default:
			cancel()
		}
	}}
	var out, errb bytes.Buffer
	if err := ctPollCmd(ctx, []string{"--every", "24h"}, &out, &errb, getenv, deps); err != nil {
		t.Fatalf("ct-poll --every stopped: %v\n%s", err, errb.String())
	}
	if !strings.Contains(errb.String(), renewedSinceMessage) {
		t.Fatalf("the reload is not logged:\n%s", errb.String())
	}
	serials := f.core.SerialsFor(submit.OwnedDomainsPath)
	if len(serials) != 3 || serials[1] != serials[0] || serials[2] == serials[0] {
		t.Fatalf("certificate serials of the owned-domain requests %q: want old, old (401), renewed", serials)
	}
}

// firstWaitClock is a fake clock that calls hook in its first wait.
type firstWaitClock struct {
	*clock.Fake
	hook func()
	done bool
}

func (c *firstWaitClock) Sleep(ctx context.Context, d time.Duration) error {
	if !c.done {
		c.done = true
		c.hook()
	}
	return c.Fake.Sleep(ctx, d)
}

// refusedAfterARenewal makes the core answer the calls on path with 503 and
// then 401. The service renews while the command waits to try again after
// the 503, so at the 401 a newer certificate is on disk.
func (f *enrolledFixture) refusedAfterARenewal(t *testing.T, path string) *firstWaitClock {
	t.Helper()
	f.core.FailNext(path, http.StatusServiceUnavailable, http.StatusUnauthorized)
	return &firstWaitClock{Fake: f.clk.(*clock.Fake), hook: func() { f.renewOnDisk(t) }}
}

// wantNoReload fails unless a command run once stopped at the 401 of
// refusedAfterARenewal, with the certificate it started with.
func (f *enrolledFixture) wantNoReload(t *testing.T, clk *firstWaitClock, path, stderr string, err error) {
	t.Helper()
	if !clk.done {
		t.Fatal("the service did not renew: the test proves nothing")
	}
	if err == nil || !strings.Contains(err.Error(), "the core refused this collector's certificate (HTTP 401)") {
		t.Fatalf("error %v, want the refusal", err)
	}
	if strings.Contains(stderr, renewedSinceMessage) {
		t.Error("a command run once read the identity again")
	}
	if s := f.core.SerialsFor(path); len(s) != 2 || s[0] != s[1] {
		t.Errorf("certificate serials on %s %q: want two calls (503, 401) with the first certificate", path, s)
	}
}

// TestEnrolledAdapterRunOnceDoesNotReload: without --every, adapter run
// stops at a 401 even when the service has renewed the certificate since it
// started: the next run reads the renewed one.
func TestEnrolledAdapterRunOnceDoesNotReload(t *testing.T) {
	f := newSubmitFixture(t)
	env := f.adapterEnv(map[string]string{"MEISCOPE_ADAPTER_STATE_FILE": filepath.Join(t.TempDir(), "cursors.json")})
	clk := f.refusedAfterARenewal(t, submit.ObservationsPath)
	deps := adapterTestDeps(nil)
	deps.clk = clk
	var out, errb bytes.Buffer
	err := adapterCmd(context.Background(), []string{"run", "--config", writeConfig(t)}, &out, &errb, env, deps)
	f.wantNoReload(t, clk, submit.ObservationsPath, errb.String(), err)
}

// TestEnrolledCTPollOnceDoesNotReload: as for adapter run.
func TestEnrolledCTPollOnceDoesNotReload(t *testing.T) {
	f := newSubmitFixture(t)
	f.core.Submit.SetDomains("owned.example")
	getenv := f.ctEnv(t, map[string]string{"MEISCOPE_CT_STATE_FILE": filepath.Join(t.TempDir(), "ct-state.json")})
	clk := f.refusedAfterARenewal(t, submit.OwnedDomainsPath)
	deps := testDeps(nil)
	deps.clk = clk
	var out, errb bytes.Buffer
	err := ctPollCmd(context.Background(), nil, &out, &errb, getenv, deps)
	f.wantNoReload(t, clk, submit.OwnedDomainsPath, errb.String(), err)
}

// expireAfterARenewal has the service renew, and then the certificate that a
// command started before it holds expire (the renewed one is still valid).
func (f *enrolledFixture) expireAfterARenewal(t *testing.T) {
	t.Helper()
	old, err := identity.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	f.renewOnDisk(t)
	clk := f.clk.(*clock.Fake)
	clk.Advance(old.NotAfter().Add(time.Minute).Sub(clk.Now()))
	renewed, err := identity.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	if !clk.Now().Before(renewed.NotAfter()) {
		t.Fatal("the renewed certificate has expired too: the test proves nothing")
	}
	f.core.DropConnections()
}

// TestEnrolledEveryTakesTheRenewalAfterExpiry: when the certificate a
// long-lived command started with has expired, the TLS handshake fails, so
// there is no 401 to react to. The command takes the service's renewal from
// disk before its next cycle and goes on.
func TestEnrolledEveryTakesTheRenewalAfterExpiry(t *testing.T) {
	for name, c := range map[string]struct {
		path string
		run  func(ctx context.Context, f *enrolledFixture, clk clock.Clock, errb *bytes.Buffer) error
	}{
		"adapter run": {submit.ObservationsPath, func(ctx context.Context, f *enrolledFixture, clk clock.Clock, errb *bytes.Buffer) error {
			// The first cycle's submission fails (503), so that the second has something to send.
			f.core.Fail(submit.ObservationsPath, http.StatusServiceUnavailable)
			deps := adapterTestDeps(nil)
			deps.clk = clk
			env := f.adapterEnv(map[string]string{"MEISCOPE_ADAPTER_STATE_FILE": filepath.Join(t.TempDir(), "cursors.json")})
			return adapterCmd(ctx, []string{"run", "--config", writeConfig(t), "--every", "24h"}, &bytes.Buffer{}, errb, env, deps)
		}},
		"ct-poll": {submit.OwnedDomainsPath, func(ctx context.Context, f *enrolledFixture, clk clock.Clock, errb *bytes.Buffer) error {
			f.core.Submit.SetDomains("owned.example")
			deps := testDeps(nil)
			deps.clk = clk
			env := f.ctEnv(t, map[string]string{"MEISCOPE_CT_STATE_FILE": filepath.Join(t.TempDir(), "ct-state.json")})
			return ctPollCmd(ctx, []string{"--every", "24h"}, &bytes.Buffer{}, errb, env, deps)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSubmitFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			before := 0
			clk := &everyClock{Fake: f.clk.(*clock.Fake), every: 24 * time.Hour, wait: func(n int) {
				switch n {
				case 1:
					before = f.core.Requests(c.path)
					f.core.Fail(c.path, 0)
					f.expireAfterARenewal(t)
				case 3:
					cancel()
				}
			}}
			var errb bytes.Buffer
			if err := c.run(ctx, f, clk, &errb); err != nil {
				t.Fatalf("%s --every stopped: %v\n%s", name, err, errb.String())
			}
			serials := f.core.SerialsFor(c.path)
			if before == 0 || len(serials) <= before {
				t.Fatalf("%d requests before the expiry, %d after it:\n%s", before, len(serials)-before, errb.String())
			}
			if serials[before] == serials[0] {
				t.Fatalf("certificate serials %q: want the renewed one from request %d on", serials, before+1)
			}
		})
	}
}

// TestEnrolledEveryWithAnExpiredCertificateAndNoRenewal: with no renewal on
// disk an expired certificate changes nothing: ct-poll --every goes on, says
// why its cycles fail, and never reaches the core.
func TestEnrolledEveryWithAnExpiredCertificateAndNoRenewal(t *testing.T) {
	f := newSubmitFixture(t)
	f.core.Submit.SetDomains("owned.example")
	getenv := f.ctEnv(t, map[string]string{"MEISCOPE_CT_STATE_FILE": filepath.Join(t.TempDir(), "ct-state.json")})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	deps := testDeps(nil)
	deps.clk = &everyClock{Fake: f.clk.(*clock.Fake), every: 24 * time.Hour, wait: func(n int) {
		switch n {
		case 1:
			f.clk.(*clock.Fake).Advance(31 * 24 * time.Hour)
			f.core.DropConnections()
		case 3:
			cancel()
		}
	}}
	var out, errb bytes.Buffer
	if err := ctPollCmd(ctx, []string{"--every", "24h"}, &out, &errb, getenv, deps); err != nil {
		t.Fatalf("ct-poll --every stopped: %v", err)
	}
	if n := strings.Count(errb.String(), "if the clock is right, the core refuses the connection; if not, correct it"); n != 2 {
		t.Fatalf("the expiry is logged %d times over 2 cycles:\n%s", n, errb.String())
	}
	if n := f.core.Requests(submit.OwnedDomainsPath); n != 1 {
		t.Fatalf("%d owned-domain requests, want only the one before the expiry", n)
	}
}

// TestReloadExpiredFromTheMomentOfExpiry: with a renewal on disk, nothing is
// read while the certificate in use is valid; from its expiry on the renewal
// is taken, and the log says so and nothing else. A command without an
// identity has nothing to read.
func TestReloadExpiredFromTheMomentOfExpiry(t *testing.T) {
	f := newSubmitFixture(t)
	store, err := identity.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	f.renewOnDisk(t)
	clk, expiry, gen := f.clk.(*clock.Fake), store.NotAfter(), store.Generation()
	log := &logBuffer{}
	l := slog.New(slog.NewJSONHandler(log, nil))
	reloadExpired(nil, clk, l)
	clk.Advance(expiry.Add(-time.Second).Sub(clk.Now()))
	reloadExpired(store, clk, l)
	if store.Generation() != gen || len(log.b.Bytes()) != 0 {
		t.Fatalf("a second before the expiry the identity was read again: %s", log.b.String())
	}
	clk.Advance(time.Second)
	reloadExpired(store, clk, l)
	if store.Generation() == gen || !store.NotAfter().After(expiry) {
		t.Fatal("the renewal was not taken at the expiry")
	}
	if n := log.count(t, "INFO", "the certificate this command held has expired; the service has renewed it since: going on with the renewed one"); n != 1 || strings.Count(log.b.String(), "\n") != 1 {
		t.Fatalf("want one line that says the renewal was taken:\n%s", log.b.String())
	}
	if !strings.Contains(log.b.String(), `"expired":"`+expiry.Format(time.RFC3339)) {
		t.Errorf("the log does not name the expiry %v:\n%s", expiry, log.b.String())
	}
}

// TestReloadExpiredSaysWhenTheIdentityCannotBeRead: the certificate has
// expired and the identity on disk cannot be loaded: the command keeps what
// it has and the log says why.
func TestReloadExpiredSaysWhenTheIdentityCannotBeRead(t *testing.T) {
	f := newSubmitFixture(t)
	store, err := identity.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	gen := store.Generation()
	if err := os.Remove(filepath.Join(f.dir, "identity.pem")); err != nil {
		t.Fatal(err)
	}
	f.clk.(*clock.Fake).Advance(31 * 24 * time.Hour)
	log := &logBuffer{}
	reloadExpired(store, f.clk, slog.New(slog.NewJSONHandler(log, nil)))
	if n := log.count(t, "WARN", "the collector certificate has expired and the identity could not be read again"); n != 1 {
		t.Fatalf("logged %d times, want once: %v", n, log.messages(t, "WARN"))
	}
	if store.Generation() != gen {
		t.Fatal("the identity in use changed")
	}
}
