package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/buffer"

	"github.com/uvamai/meiscope-collector/internal/adapter"
	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/submit"
	"github.com/uvamai/meiscope-collector/internal/submit/submittest"
)

// switchRun is an enrolled host whose core has its own switch for store and
// file observations, and the recorded osquery outputs (125
// observations). Every call of run is a new process: only files persist.
type switchRun struct {
	*enrolledFixture
	env   func(string) string
	deps  adapterDeps
	cfg   string
	state string
	extra string // one more osqueryi output, empty until newOutput
}

func newSwitchRun(t *testing.T, buffered bool) *switchRun {
	t.Helper()
	f := newSubmitFixture(t)
	state := t.TempDir()
	extra := map[string]string{"MEISCOPE_ADAPTER_STATE_FILE": filepath.Join(state, "cursors.json")}
	if buffered {
		extra["MEISCOPE_BUFFER_DIR"] = filepath.Join(state, "buffer")
	}
	s := &switchRun{
		enrolledFixture: f, env: f.adapterEnv(extra), state: state, cfg: writeConfig(t),
		extra: filepath.Join(state, "new-meiscope_keystores_posix.json"),
		deps:  adapterTestDeps(staticCreds{"buffer_key": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))}),
	}
	var insts []adapter.Config
	b, err := os.ReadFile(s.cfg)
	if err == nil {
		err = json.Unmarshal(b, &insts)
	}
	if err != nil {
		t.Fatal(err)
	}
	insts[0].Settings["files"] += "," + s.extra
	b, _ = json.Marshal(insts)
	for p, content := range map[string][]byte{s.cfg: b, s.extra: []byte("[]")} {
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func (s *switchRun) run(t *testing.T) string {
	t.Helper()
	var out, errb bytes.Buffer
	if err := adapterCmd(context.Background(), []string{"run", "--config", s.cfg}, &out, &errb, s.env, s.deps); err != nil {
		t.Fatalf("%v\n%s", err, errb.String())
	}
	return errb.String()
}

func (s *switchRun) wantStored(t *testing.T, accepted, duplicates int) {
	t.Helper()
	core := s.core.Submit
	if a, d := len(core.Accepted()), core.Duplicates(); a != accepted || d != duplicates || len(core.Errors()) != 0 {
		t.Fatalf("the core stored %d observations and saw %d duplicates (errors %v), want %d and %d", a, d, core.Errors(), accepted, duplicates)
	}
}

// TestCoreSwitchOffThenOnLosesNothing is the core's switch end to end: the collector
// sends store and file observations to a core that has them switched off,
// more than once, and everything arrives, once, after the core's switch is
// on, with and without the local buffer.
func TestCoreSwitchOffThenOnLosesNothing(t *testing.T) {
	for name, buffered := range map[string]bool{"buffered": true, "direct": false} {
		t.Run(name, func(t *testing.T) {
			s := newSwitchRun(t, buffered)
			core := s.core.Submit
			core.SetLocalStore(false)
			s.run(t)
			if len(core.Rejected()) != 125 {
				t.Fatalf("the core rejected %d observations, want 125", len(core.Rejected()))
			}
			s.run(t)
			s.wantStored(t, 0, 0)

			core.SetLocalStore(true)
			s.run(t)
			s.wantStored(t, 125, 0)
			before := s.core.Requests(submit.ObservationsPath)
			s.run(t)
			s.wantStored(t, 125, 0)
			if n := s.core.Requests(submit.ObservationsPath); n != before {
				t.Fatalf("a run with nothing new made %d requests", n-before)
			}
			s.mTLSOnly(t, submit.ObservationsPath)
		})
	}
}

// Log lines of a change of the core's switch.
const (
	switchedOff = "the core has store and file observations switched off"
	switchedOn  = "the core no longer has store and file observations switched off"
)

// batchSizes counts the observations in each batch from the given one on.
func (s *switchRun) batchSizes(from int) []int {
	var out []int
	for _, b := range s.core.Submit.Batches()[from:] {
		out = append(out, bytes.Count(b, []byte(`"method":`)))
	}
	return out
}

// TestCoreSwitchEveryLogsEachChangeOnce runs one process for eight cycles:
// the core's switch is off, on, off and on again, and a new output is read
// each time it goes off. Each change is logged once, an attempt while it is off
// costs one observation, and all of it arrives.
func TestCoreSwitchEveryLogsEachChangeOnce(t *testing.T) {
	for name, buffered := range map[string]bool{"buffered": true, "direct": false} {
		t.Run(name, func(t *testing.T) {
			s := newSwitchRun(t, buffered)
			core := s.core.Submit
			core.SetLocalStore(false)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			var out, errb bytes.Buffer
			from := 0
			clk := &everyClock{Fake: clock.NewFake(time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC)), every: time.Hour, wait: func(n int) {
				switch n { // after cycle n
				case 1:
					from = len(core.Batches())
					if !strings.Contains(errb.String(), switchedOff) {
						t.Errorf("not logged in the first cycle:\n%s", errb.String())
					}
				case 3:
					if got := s.batchSizes(from); !slices.Equal(got, []int{1, 1}) {
						t.Errorf("two cycles while off sent batches of %v, want one observation each", got)
					}
					s.wantStored(t, 0, 0)
					core.SetLocalStore(true)
				case 4:
					s.wantStored(t, 125, 0)
				case 5:
					core.SetLocalStore(false)
					s.newOutput(t)
				case 7:
					s.wantStored(t, 125, 0)
					core.SetLocalStore(true)
				case 8:
					cancel()
				}
			}}
			deps := s.deps
			deps.clk = clk
			if err := adapterCmd(ctx, []string{"run", "--config", s.cfg, "--every", "1h"}, &out, &errb, s.env, deps); err != nil {
				t.Fatal(err)
			}
			s.wantStored(t, 126, 0)
			for msg, want := range map[string]int{switchedOff: 2, switchedOn: 2} {
				if n := strings.Count(errb.String(), msg); n != want {
					t.Errorf("%q logged %d times, want %d", msg, n, want)
				}
			}
			if strings.Contains(errb.String(), "rejected by the core") {
				t.Error("a withheld observation was logged as rejected")
			}
		})
	}
}

// newOutput makes osquery report one more keystore file.
func (s *switchRun) newOutput(t *testing.T) {
	t.Helper()
	if err := os.WriteFile(s.extra, []byte(`[{"mode":"0600","mtime":"1792878874","path":"/opt/new/keystore.p12","sha256":"`+strings.Repeat("0a", 32)+`","size":"2547","uid":"0"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestCoreSwitchWithNewDataWhileHeld: with some observations held, what an
// adapter reads next stays with the adapter (its cursor is kept) and arrives in
// the first run after the core's switch is on. The logs show the state in
// every run without repeating the warning.
func TestCoreSwitchWithNewDataWhileHeld(t *testing.T) {
	s := newSwitchRun(t, true)
	core := s.core.Submit
	core.SetLocalStore(false)
	log := s.run(t)
	for _, want := range []string{
		switchedOff, "buffer_depth=0 buffer_held=125",
		"with MEISCOPE_BUFFER_DIR the rejected ones are kept there, all others are read again from their source; they are sent once its switch is on",
	} {
		if strings.Count(log, want) != 1 {
			t.Fatalf("%q not logged once:\n%s", want, log)
		}
	}
	cursors, err := os.ReadFile(filepath.Join(s.state, "cursors.json"))
	if err != nil {
		t.Fatal(err)
	}
	s.newOutput(t)
	log = s.run(t)
	if strings.Contains(log, switchedOff) || !strings.Contains(log, "buffer_held=125") || !strings.Contains(log, "observations=1 withheld=1") {
		t.Fatalf("second run:\n%s", log)
	}
	if now, _ := os.ReadFile(filepath.Join(s.state, "cursors.json")); !bytes.Equal(cursors, now) {
		t.Fatalf("the cursor moved over an observation nobody has: %s", now)
	}
	core.SetLocalStore(true)
	log = s.run(t)
	s.wantStored(t, 126, 0)
	if strings.Count(log, switchedOn) != 1 || !strings.Contains(log, "buffer_held=0") || !strings.Contains(log, "sent=126 accepted=126") {
		t.Fatalf("third run:\n%s", log)
	}
}

// TestHeldObservationsDoNotBlockTheBuffer: when the core refuses the request
// that offers the held observations, what waits in the buffer is still sent;
// after a 401 nothing is.
func TestHeldObservationsDoNotBlockTheBuffer(t *testing.T) {
	for status, wantDepth := range map[int]string{http.StatusBadRequest: "buffer_depth=0", http.StatusUnauthorized: "buffer_depth=1"} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			s := newSwitchRun(t, true)
			s.core.Submit.SetLocalStore(false)
			s.run(t)
			creds, err := s.deps.creds(s.env)
			if err != nil {
				t.Fatal(err)
			}
			b, err := openBuffer(context.Background(), s.env, creds, buffer.Options{Dir: filepath.Join(s.state, "buffer"), Policy: privacy.Full(), Owner: ownerIn(t, stateDir(s.env)), Clock: s.deps.clk, Log: quietLog()})
			if err != nil {
				t.Fatal(err)
			}
			if err := b.Enqueue(context.Background(), []submit.Observation{{
				Target: submit.Target{Kind: submit.KindHostPortSNI, Host: "web01.example.test", Port: 443}, Method: submit.MethodProbe,
				ObservedAt: s.deps.clk.Now(), Outcome: submit.OutcomeRefused,
			}}); err != nil {
				t.Fatal(err)
			}
			before := s.core.Requests(submit.ObservationsPath)
			err = adapterCmd(context.Background(), []string{"run", "--config", s.cfg}, io.Discard, io.Discard, s.env, s.deps)
			if err == nil || !strings.Contains(err.Error(), "is in use by the collector service or another command") || s.core.Requests(submit.ObservationsPath) != before {
				t.Fatalf("while another one has the buffer: %v", err)
			}
			_ = b.Close()
			s.core.FailNext(submit.ObservationsPath, status)
			var out, errb bytes.Buffer
			err = adapterCmd(context.Background(), []string{"run", "--config", s.cfg}, &out, &errb, s.env, s.deps)
			if err == nil || !strings.Contains(errb.String(), wantDepth+" buffer_held=125") {
				t.Fatalf("error %v\n%s", err, errb.String())
			}
			if n := s.core.Requests(submit.ObservationsPath) - before; status == http.StatusUnauthorized && n != 1 {
				t.Fatalf("%d requests after a 401, want 1", n)
			}
		})
	}
}

// TestDirectSinkSendsTheOthers: without a buffer too, observations the
// core's switch does not concern are sent although others of the same result
// are withheld, before and after the state is known.
func TestDirectSinkSendsTheOthers(t *testing.T) {
	core, err := submittest.NewCore()
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	core.SetLocalStore(false)
	sub, err := submit.New(core.URL, core.Client(), privacy.Full())
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC)
	mixed := func(cycle int) []submit.Observation {
		file := submit.Observation{
			Target: submit.Target{Kind: submit.KindFile, Host: "app01.example.test", Path: "/opt/a.jks"}, Method: submit.MethodAdapter,
			ObservedAt: at, Outcome: submit.OutcomeReached,
			Adapter: &submit.AdapterEvidence{Source: "osquery", File: &submit.FileDigest{SHA256: strings.Repeat("0a", 32)}},
		}
		second := file
		second.Target.Path = "/opt/b.jks"
		return []submit.Observation{file, second, {
			Target: submit.Target{Kind: submit.KindHostPortSNI, Host: "web01.example.test", Port: 443}, Method: submit.MethodProbe,
			ObservedAt: at.Add(time.Duration(cycle) * time.Hour), Outcome: submit.OutcomeRefused,
		}}
	}
	d := directSink{mode: inMode(privacy.Full()), sub: sub, sw: &coreSwitch{log: quietLog()}, log: quietLog()}
	for cycle := 1; cycle <= 2; cycle++ {
		if err := d.Enqueue(context.Background(), mixed(cycle)); !errors.Is(err, submit.ErrWithheld) || len(core.Accepted()) != cycle {
			t.Fatalf("cycle %d: %v, %d stored", cycle, err, len(core.Accepted()))
		}
	}
	core.SetLocalStore(true)
	if err := d.Enqueue(context.Background(), mixed(3)); err != nil || len(core.Accepted()) != 5 || core.Duplicates() != 0 {
		t.Fatalf("%v, %d stored, %d duplicates, errors %v", err, len(core.Accepted()), core.Duplicates(), core.Errors())
	}
}

// TestDirectSinkRemembersTheSwitch: a result without store and file
// observations says nothing about the core's switch. The next one that has some
// still offers the core one of them, not all.
func TestDirectSinkRemembersTheSwitch(t *testing.T) {
	core, err := submittest.NewCore()
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	core.SetLocalStore(false)
	sub, err := submit.New(core.URL, core.Client(), privacy.Full())
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC)
	var files []submit.Observation
	for _, p := range []string{"/opt/a.jks", "/opt/b.jks", "/opt/c.jks"} {
		files = append(files, submit.Observation{
			Target: submit.Target{Kind: submit.KindFile, Host: "app01.example.test", Path: p}, Method: submit.MethodAdapter,
			ObservedAt: at, Outcome: submit.OutcomeReached,
			Adapter: &submit.AdapterEvidence{Source: "osquery", File: &submit.FileDigest{SHA256: strings.Repeat("0a", 32)}},
		})
	}
	probe := submit.Observation{
		Target: submit.Target{Kind: submit.KindHostPortSNI, Host: "web01.example.test", Port: 443}, Method: submit.MethodProbe,
		ObservedAt: at, Outcome: submit.OutcomeRefused,
	}
	var logs bytes.Buffer
	d := directSink{mode: inMode(privacy.Full()), sub: sub, sw: &coreSwitch{log: slog.New(slog.NewTextHandler(&logs, nil))}, log: quietLog()}
	ctx := context.Background()
	if err := d.Enqueue(ctx, files); !errors.Is(err, submit.ErrWithheld) {
		t.Fatal(err)
	}
	if err := d.Enqueue(ctx, []submit.Observation{probe}); err != nil || len(core.Accepted()) != 1 {
		t.Fatalf("%v, %d stored", err, len(core.Accepted()))
	}
	before := len(core.Rejected())
	if err := d.Enqueue(ctx, files); !errors.Is(err, submit.ErrWithheld) || len(core.Rejected())-before != 1 {
		t.Fatalf("%v, %d observations offered while the switch is off, want 1", err, len(core.Rejected())-before)
	}
	if strings.Count(logs.String(), switchedOff) != 1 || strings.Contains(logs.String(), switchedOn) {
		t.Fatalf("logged:\n%s", logs.String())
	}
}
