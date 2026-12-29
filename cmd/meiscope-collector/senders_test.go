package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/buffer"
	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/ct"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/submit"
	"github.com/uvamai/meiscope-collector/internal/submit/submittest"
)

// logHost is the name in what CT sends: that of the service it asked. The
// certificate is sent as it is, so the names in it stay readable in
// metadata-only mode too.
const logHost = "127.0.0.1"

// sender is one way from a source to a core of its own.
type sender struct {
	core    *submittest.Core
	marker  string           // is in every batch of the mode that sends names
	send    func() error     // sends something with names in it
	service *enrolledRuntime // the service that sends, if it is one
}

func coreFor(t *testing.T, mode modeSource) (*submittest.Core, *submit.Client) {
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

func serviceFor(t *testing.T, mode modeSource) (*enrolledFixture, *enrolledRuntime) {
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
	// As in run, the core's answer is read from the scopes fetched before any
	// submission; the service's gate sends nothing until then.
	rt.dm.note(submit.DataModeAnswer{Status: http.StatusOK, Value: submit.DataModeFull, Present: true})
	return f, rt
}

// senders are all of them, by name. TestEveryWayOutIsKnown says which code is
// behind them.
var senders = map[string]func(t *testing.T, mode modeSource, log *slog.Logger) sender{
	"probes of a scope file": func(t *testing.T, mode modeSource, log *slog.Logger) sender {
		core, sub := coreFor(t, mode)
		s, err := newProbeSchedule(newProbeFixture(t).env(nil), mode, sub, io.Discard, log)
		if err != nil {
			t.Fatal(err)
		}
		return sender{core: core, marker: markedName, send: func() error { return s.submit(context.Background(), markedObservations()) }}
	},
	"probes of the service": func(t *testing.T, mode modeSource, _ *slog.Logger) sender {
		f, rt := serviceFor(t, mode)
		return sender{core: f.core.Submit, marker: markedName, send: func() error { return rt.sched.submit(context.Background(), markedObservations()) }, service: rt}
	},
	"CT of the service": func(t *testing.T, mode modeSource, _ *slog.Logger) sender {
		f, rt := serviceFor(t, mode)
		return sender{core: f.core.Submit, marker: logHost, send: func() error { return rt.ctPoll(context.Background()) }, service: rt}
	},
	"ct-poll": func(t *testing.T, mode modeSource, log *slog.Logger) sender {
		core, sub := coreFor(t, mode)
		core.SetDomains("owned.example")
		cs, _ := fakeCTServices(t)
		env := map[string]string{"MEISCOPE_CT_CERTSPOTTER_URL": cs.URL, "MEISCOPE_CT_CRTSH_FALLBACK": "false"}
		cfg, err := ct.LoadConfig(func(k string) string { return env[k] })
		if err != nil {
			t.Fatal(err)
		}
		deps := testDeps(nil)
		deps.rt = http.DefaultTransport
		poller, st, err := ctSetup(cfg, deps, nil, log)
		if err != nil {
			t.Fatal(err)
		}
		return sender{core: core, marker: logHost, send: func() error {
			return pollOnce(context.Background(), poller, st, "", mode, sub, "", io.Discard, log)
		}}
	},
	"adapter without a buffer": func(t *testing.T, mode modeSource, log *slog.Logger) sender {
		core, sub := coreFor(t, mode)
		d := directSink{mode: mode, sub: sub, sw: &coreSwitch{log: log}, log: log}
		return sender{core: core, marker: markedName, send: func() error { return d.Enqueue(context.Background(), markedObservations()) }}
	},
	"adapter with a buffer": func(t *testing.T, mode modeSource, log *slog.Logger) sender {
		core, sub := coreFor(t, mode)
		ctx := context.Background()
		key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, buffer.KeySize))
		return sender{core: core, marker: markedName, send: func() error {
			buf, err := openBuffer(ctx, envOf(nil), staticCreds{DefaultBufferKeyRef: key}, buffer.Options{Dir: t.TempDir(), Policy: mode(), Clock: clock.System{}, Log: log})
			if err != nil {
				return err
			}
			defer func() { _ = buf.Close() }()
			if err := buf.Enqueue(ctx, markedObservations()); err != nil {
				return err
			}
			_, err = buf.Flush(ctx, sub, submit.MaxBatch)
			return err
		}}
	},
}

// TestSendersKeepNamesIn: each way from a source to the core brings the
// observations into the form of the mode itself, so that the gate of the client
// has nothing to refuse. Without a mode none of them sends anything.
func TestSendersKeepNamesIn(t *testing.T) {
	for name, start := range senders {
		t.Run(name, func(t *testing.T) {
			sent := func(p privacy.Policy) (string, string, error) {
				var log bytes.Buffer
				s := start(t, inMode(p), slog.New(slog.NewTextHandler(&log, nil)))
				err := s.send()
				if len(s.core.Errors()) != 0 {
					t.Errorf("%s: the core cannot read a batch: %v", p, s.core.Errors())
				}
				var wire strings.Builder
				for _, b := range s.core.Batches() {
					wire.Write(b)
				}
				if s.service != nil {
					answer := httptest.NewRecorder()
					s.service.handler(http.NotFoundHandler()).ServeHTTP(answer, httptest.NewRequest(http.MethodGet, "/status", nil))
					if b := answer.Body.String(); answer.Code != http.StatusOK || strings.Contains(b, markedName) {
						t.Errorf("%s: GET /status is %d: %s", p, answer.Code, b)
					}
				}
				return wire.String(), s.marker, err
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

// TestTheModeChangesWhileAllSend: all senders work at the same time when the
// mode becomes metadata-only. A batch that is on its way then has one form as a
// whole or is refused by the gate. What starts later has no name in it, and
// each sender goes on.
func TestTheModeChangesWhileAllSend(t *testing.T) {
	const rounds = 3 // before the change, and after it
	was, is := privacy.Full(), hashingPolicy(t)
	var policy atomic.Pointer[privacy.Policy]
	policy.Store(&was)
	mode := modeSource(func() privacy.Policy { return *policy.Load() })
	var changed atomic.Bool
	var before, all sync.WaitGroup
	var services []*enrolledRuntime
	for name, start := range senders {
		s := start(t, mode, quietLog())
		if s.service != nil {
			services = append(services, s.service)
		}
		before.Add(1)
		all.Go(func() {
			seen, hashed := 0, 0
			for round, late := 1, 0; late < rounds; round++ {
				after := changed.Load()
				err := s.send()
				batches := s.core.Batches()[seen:]
				seen += len(batches)
				for _, b := range batches {
					readable, masked := bytes.Contains(b, []byte(s.marker)), bytes.Contains(b, []byte(`"h1:`))
					if readable == masked || after && readable {
						t.Errorf("%s: after the change: %v, a batch: %s", name, after, b)
					}
					if masked {
						hashed++
					}
				}
				var refused *privacy.FormError
				if err != nil && (after || !errors.As(err, &refused)) {
					t.Errorf("%s: after the change: %v, error: %v", name, after, err)
				}
				if after {
					late++
				}
				if round == rounds {
					before.Done()
				}
			}
			if hashed == 0 || len(s.core.Errors()) != 0 {
				t.Errorf("%s: %d batches after the change, errors of the core: %v", name, hashed, s.core.Errors())
			}
		})
	}
	before.Wait()
	policy.Store(&is)
	for _, rt := range services {
		rt.loadMode(context.Background())
	}
	changed.Store(true)
	all.Wait()
}

// TestTheModeChangesInTheMiddle: the mode becomes metadata-only after a sender
// has asked for it n times. What it made readable before that is refused by the
// gate, which asks last.
func TestTheModeChangesInTheMiddle(t *testing.T) {
	was, is := privacy.Full(), hashingPolicy(t)
	for name, start := range senders {
		refusals := 0
		for n := 1; ; n++ {
			asked := 0
			s := start(t, func() privacy.Policy {
				if asked++; asked > n {
					return is
				}
				return was
			}, quietLog())
			if s.service != nil {
				refusals++ // it answers from memory (loadMode); its code is that of the others
				break
			}
			asked = 0
			err := s.send()
			if asked <= n {
				break // it was over before the change
			}
			var refused *privacy.FormError
			if errors.As(err, &refused) {
				refusals++
			} else if err != nil {
				t.Errorf("%s, change after %d: %v", name, n, err)
			}
			for _, b := range s.core.Batches() {
				if bytes.Contains(b, []byte(s.marker)) {
					t.Errorf("%s, change after %d: %s", name, n, b)
				}
			}
		}
		if refusals == 0 {
			t.Errorf("%s: the gate never refused anything", name)
		}
	}
}
