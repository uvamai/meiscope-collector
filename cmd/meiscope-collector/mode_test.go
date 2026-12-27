package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/adapter"
	"github.com/uvamai/meiscope-collector/internal/buffer"
	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/ct"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/submit"
	"github.com/uvamai/meiscope-collector/internal/submit/submittest"
)

const markedName = "zz-marker" // is in every name of markedObservations

func hashingPolicy(t *testing.T) privacy.Policy {
	t.Helper()
	p, err := privacy.MetadataOnly(privacy.NewKey())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// markedObservations are two that metadata-only mode sends, and one for which it
// has no form.
func markedObservations() []submit.Observation {
	at := time.Date(2026, 10, 24, 0, 0, 0, 0, time.UTC)
	return []submit.Observation{
		{
			Target: submit.Target{Kind: submit.KindHostPortSNI, Host: "a." + markedName + ".example", Port: 443, SNI: "b." + markedName + ".example"},
			Method: submit.MethodProbe, ObservedAt: at, Outcome: submit.OutcomeRefused,
		},
		{
			Target: submit.Target{Kind: submit.KindFile, Host: "c." + markedName + ".example", Path: "/opt/" + markedName + ".jks"},
			Method: submit.MethodAdapter, ObservedAt: at, Outcome: submit.OutcomeReached,
			Adapter: &submit.AdapterEvidence{Source: "osquery", File: &submit.FileDigest{SHA256: strings.Repeat("0a", 32)}},
		},
		{Target: submit.Target{Kind: submit.KindHostPortSNI, Host: "d." + markedName + ".example", Port: 443}, Method: submit.MethodAdapter, ObservedAt: at, Outcome: submit.OutcomeRefused},
	}
}

// TestSendersKeepNamesIn: each way from a source to the core brings the
// observations into the form of the mode itself, so that the gate of the client
// has nothing to refuse. Without a mode none of them sends anything.
func TestSendersKeepNamesIn(t *testing.T) {
	// CT names the service it asked. The names in a certificate are public, and
	// it is sent as it is.
	const logHost = "127.0.0.1"
	type sender func(t *testing.T, mode modeSource, log *slog.Logger) (core *submittest.Core, marker string, send func() error)
	client := func(t *testing.T, mode modeSource) (*submittest.Core, *submit.Client) {
		t.Helper()
		core, err := submittest.NewCore()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(core.Close)
		sub, err := submit.New(core.URL, core.Client(), mode)
		if err != nil {
			t.Fatal(err)
		}
		return core, sub
	}
	service := func(t *testing.T, mode modeSource) (*enrolledFixture, *enrolledRuntime) {
		t.Helper()
		f := newEnrolledFixture(t, clock.NewFake(time.Now().Truncate(time.Second)), 0)
		cs, _ := fakeCTServices(t)
		f.env[envCTInterval] = "1h"
		f.env["MEISCOPE_CT_CERTSPOTTER_URL"] = cs.URL
		f.env["MEISCOPE_CT_CRTSH_FALLBACK"] = "false"
		f.core.Submit.SetDomains("owned.example")
		rt := f.runtime(t, platform.Config{})
		rt.readMode = func(context.Context) (privacy.Policy, error) {
			if p := mode(); p.Valid() {
				return p, nil
			}
			return privacy.Policy{}, privacy.ErrNoPolicy
		}
		rt.loadMode(context.Background())
		return f, rt
	}
	senders := map[string]sender{
		"probes of a scope file": func(t *testing.T, mode modeSource, log *slog.Logger) (*submittest.Core, string, func() error) {
			core, sub := client(t, mode)
			s, err := newProbeSchedule(newProbeFixture(t).env(nil), mode, sub, io.Discard, log)
			if err != nil {
				t.Fatal(err)
			}
			return core, markedName, func() error { return s.submit(context.Background(), markedObservations()) }
		},
		"probes of the service": func(t *testing.T, mode modeSource, _ *slog.Logger) (*submittest.Core, string, func() error) {
			f, rt := service(t, mode)
			return f.core.Submit, markedName, func() error { return rt.sched.submit(context.Background(), markedObservations()) }
		},
		"CT of the service": func(t *testing.T, mode modeSource, _ *slog.Logger) (*submittest.Core, string, func() error) {
			f, rt := service(t, mode)
			return f.core.Submit, logHost, func() error { return rt.ctPoll(context.Background()) }
		},
		"ct-poll": func(t *testing.T, mode modeSource, log *slog.Logger) (*submittest.Core, string, func() error) {
			core, sub := client(t, mode)
			core.SetDomains("owned.example")
			cs, _ := fakeCTServices(t)
			env := map[string]string{"MEISCOPE_CT_CERTSPOTTER_URL": cs.URL, "MEISCOPE_CT_CRTSH_FALLBACK": "false"}
			cfg, err := ct.LoadConfig(func(k string) string { return env[k] })
			if err != nil {
				t.Fatal(err)
			}
			poller, st, err := ctSetup(cfg, testDeps(nil), nil, log)
			if err != nil {
				t.Fatal(err)
			}
			return core, logHost, func() error {
				return pollOnce(context.Background(), poller, st, "", mode, sub, "", io.Discard, log)
			}
		},
		"adapter without a buffer": func(t *testing.T, mode modeSource, log *slog.Logger) (*submittest.Core, string, func() error) {
			core, sub := client(t, mode)
			d := directSink{mode: mode, sub: sub, sw: &coreSwitch{log: log}, log: log}
			return core, markedName, func() error { return d.Enqueue(context.Background(), markedObservations()) }
		},
		"adapter with a buffer": func(t *testing.T, mode modeSource, log *slog.Logger) (*submittest.Core, string, func() error) {
			core, sub := client(t, mode)
			ctx := context.Background()
			key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, buffer.KeySize))
			return core, markedName, func() error {
				buf, err := openBuffer(ctx, t.TempDir(), envOf(nil), staticCreds{DefaultBufferKeyRef: key}, mode(), clock.System{}, log)
				if err != nil {
					return err
				}
				defer func() { _ = buf.Close() }()
				if err := buf.Enqueue(ctx, markedObservations()); err != nil {
					return err
				}
				_, err = buf.Flush(ctx, sub, submit.MaxBatch)
				return err
			}
		},
	}
	for name, s := range senders {
		t.Run(name, func(t *testing.T) {
			sent := func(p privacy.Policy) (string, string, error) {
				var log bytes.Buffer
				core, marker, send := s(t, inMode(p), slog.New(slog.NewTextHandler(&log, nil)))
				err := send()
				if len(core.Errors()) != 0 {
					t.Errorf("%s: the core cannot read a batch: %v", p, core.Errors())
				}
				var wire strings.Builder
				for _, b := range core.Batches() {
					wire.Write(b)
				}
				return wire.String(), marker, err
			}
			if wire, marker, err := sent(privacy.Full()); err != nil || !strings.Contains(wire, marker) {
				t.Errorf("full: %v, no %q in %s", err, marker, wire)
			}
			if wire, marker, err := sent(hashingPolicy(t)); err != nil || wire == "" || strings.Contains(wire, marker) {
				t.Errorf("metadata only: %v, sent %s", err, wire)
			}
			if wire, _, err := sent(privacy.Policy{}); !errors.Is(err, privacy.ErrNoPolicy) || wire != "" {
				t.Errorf("no mode: %v, sent %s", err, wire)
			}
		})
	}
}

// TestDryRunsKeepNamesIn: what a command prints or writes to a file is what it
// would send. Without a mode there is no output, and no file is made or changed.
func TestDryRunsKeepNamesIn(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "batch.json")
	for name, run := range map[string]func(t *testing.T, mode modeSource, out io.Writer, log *slog.Logger) error{
		"probes of a scope file": func(t *testing.T, mode modeSource, out io.Writer, log *slog.Logger) error {
			s, err := newProbeSchedule(newProbeFixture(t).env(nil), mode, nil, out, log)
			if err != nil {
				t.Fatal(err)
			}
			return s.submit(ctx, markedObservations())
		},
		"ct-poll": func(_ *testing.T, mode modeSource, out io.Writer, log *slog.Logger) error {
			return ctDryRun(ctx, mode, markedObservations(), "", out, log)
		},
		"ct-poll --out": func(t *testing.T, mode modeSource, out io.Writer, log *slog.Logger) error {
			if err := os.WriteFile(file, []byte("earlier"), 0o600); err != nil {
				t.Fatal(err)
			}
			err := ctDryRun(ctx, mode, markedObservations(), file, io.Discard, log)
			b, readErr := os.ReadFile(file) //nolint:gosec // a file of the test
			if readErr != nil {
				t.Fatal(readErr)
			}
			if string(b) != "earlier" {
				_, _ = out.Write(b)
			}
			return err
		},
		"adapter run": func(t *testing.T, mode modeSource, out io.Writer, log *slog.Logger) error {
			instances, err := loadAdapterConfigs(writeConfig(t), nil)
			if err != nil {
				t.Fatal(err)
			}
			instances[0].Settings["host"] = "a." + markedName + ".example"
			cursors, err := adapter.LoadCursors("")
			if err != nil {
				t.Fatal(err)
			}
			env := adapter.Env{Creds: staticCreds(nil), Clock: clock.System{}, Log: log, Features: adapter.Features{LocalStoreV1: true}}
			return adapterCycle(ctx, env, instances, cursors, mode, nil, nil, nil, out, log)
		},
	} {
		t.Run(name, func(t *testing.T) {
			printed := func(p privacy.Policy) (string, error) {
				var out bytes.Buffer
				err := run(t, inMode(p), &out, quietLog())
				return out.String(), err
			}
			if out, err := printed(privacy.Full()); err != nil || !strings.Contains(out, markedName) {
				t.Errorf("full: %v, printed %s", err, out)
			}
			if out, err := printed(hashingPolicy(t)); err != nil || !strings.Contains(out, `"h1:`) || strings.Contains(out, markedName) {
				t.Errorf("metadata only: %v, printed %s", err, out)
			}
			if out, err := printed(privacy.Policy{}); !errors.Is(err, privacy.ErrNoPolicy) || out != "" {
				t.Errorf("no mode: %v, printed %s", err, out)
			}
		})
	}
}

// TestOnlyTheModeSaysFull: no code but the one that reads the mode may name the
// mode that sends names as they are. Everything else is given the mode.
func TestOnlyTheModeSaysFull(t *testing.T) {
	var files []string
	for _, dir := range []string{".", filepath.Join("..", "..", "internal")} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			b, err := os.ReadFile(path) //nolint:gosec // the source of this repository
			if err == nil && bytes.Contains(b, []byte("privacy.Full")) {
				files = append(files, filepath.ToSlash(path))
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(files, []string{"privacymode.go"}) {
		t.Errorf("privacy.Full is in %q", files)
	}
}

// TestWhatIsNotSentIsCounted: the log says how much the mode kept back and why,
// without a name.
func TestWhatIsNotSentIsCounted(t *testing.T) {
	var log bytes.Buffer
	l := slog.New(slog.NewTextHandler(&log, nil))
	out, err := inMode(hashingPolicy(t)).apply(context.Background(), markedObservations(), l)
	if err != nil || len(out) != 2 {
		t.Fatalf("%v, %d observations", err, len(out))
	}
	if s := log.String(); strings.Count(s, "\n") != 1 || !strings.Contains(s, "not_sent.dropped.") || strings.Contains(s, markedName) {
		t.Errorf("log: %s", s)
	}
	log.Reset()
	if out, err := inMode(privacy.Full()).apply(context.Background(), markedObservations(), l); err != nil || len(out) != 3 || log.Len() != 0 {
		t.Errorf("full: %v, %d observations, log: %s", err, len(out), log.String())
	}
}
