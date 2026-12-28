package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// assertNoLineOffered is the common assertion of the unreadable wiring tests:
// one summary line, no line to paste, and the reason.
func assertNoLineOffered(t *testing.T, log *logBuffer) {
	t.Helper()
	text := log.String()
	if n := log.count(t, "WARN", "private addresses not scanned: not on MEISCOPE_INTERNAL_ALLOW"); n != 1 {
		t.Fatalf("%d summary lines, want 1:\n%s", n, text)
	}
	if strings.Contains(text, "MEISCOPE_INTERNAL_ALLOW='") {
		t.Fatalf("a line is offered although the present line cannot be read:\n%s", text)
	}
	if !strings.Contains(text, "no corrected line is offered") {
		t.Fatalf("the summary does not say no line is offered:\n%s", text)
	}
}

// TestInternalAllowUnreadableReachesTheScopeFilePath: an allow line that cannot
// be read reaches the runner through newProbeSchedule, so the one summary line
// says the present line cannot be read and offers none.
func TestInternalAllowUnreadableReachesTheScopeFilePath(t *testing.T) {
	useLoopbackPrivateRanges(t)
	f := newProbeFixture(t)
	f.writeScope(t, 1, func(sc *scope.Scope) {
		sc.Targets = []scope.Target{{Host: "127.0.0.1", Port: f.port, Protocol: scope.ProtocolTLS}}
		sc.NamesByIP = nil
	})
	log := &logBuffer{}
	s, err := newProbeSchedule(f.env(map[string]string{envInternalAllow: "10.0.0.0/8,not-an-address"}), inMode(privacy.Full()), nil, io.Discard, slog.New(slog.NewJSONHandler(log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	s.tick(context.Background())
	s.wg.Wait()
	if f.conns.Load() != 0 {
		t.Fatalf("%d connections: a private address must be refused when the line cannot be read", f.conns.Load())
	}
	assertNoLineOffered(t, log)
}

// TestInternalAllowUnreadableReachesTheSchedule: the allowUnreadable argument of
// newSchedule reaches the runner, so the summary says the present line cannot be
// read and offers none.
func TestInternalAllowUnreadableReachesTheSchedule(t *testing.T) {
	useLoopbackPrivateRanges(t)
	f := newProbeFixture(t)
	f.writeScope(t, 1, func(sc *scope.Scope) {
		sc.Targets = []scope.Target{{Host: "127.0.0.1", Port: f.port, Protocol: scope.ProtocolTLS}}
		sc.NamesByIP = nil
	})
	tr, err := scope.LoadTracker("")
	if err != nil {
		t.Fatal(err)
	}
	log := &logBuffer{}
	s := newSchedule(scopeFileSource(f.scopeFile), func() (scope.Keyring, error) { return loadKeyring(f.keysFile) }, tr, slog.New(slog.NewJSONHandler(log, nil)), nil, nil, true)
	s.submit = func(context.Context, []submit.Observation) error { return nil }
	s.tick(context.Background())
	s.wg.Wait()
	if f.conns.Load() != 0 {
		t.Fatalf("%d connections: a private address must be refused when the line cannot be read", f.conns.Load())
	}
	assertNoLineOffered(t, log)
}

// TestInternalAllowUnreadableReachesTheEnrolledPath: an unreadable allow line
// reaches the runner through newEnrolledRuntime, so the summary says the present
// line cannot be read and offers none.
func TestInternalAllowUnreadableReachesTheEnrolledPath(t *testing.T) {
	useLoopbackPrivateRanges(t)
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	f.env[envInternalAllow] = "10.0.0.0/8,not-an-address"

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var conns atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			_ = c.Close()
		}
	}()

	now := clk.Now()
	sc := scope.Scope{
		ID: "scope-a", TenantID: "tenant-1", Version: 1,
		Targets: []scope.Target{
			{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Protocol: scope.ProtocolTLS},
		},
		Policy:        scope.ScanPolicy{RatePer24: 5, Burst: 5, ConnectTimeoutSeconds: 2, CanaryPercent: 100},
		Authorisation: scope.Authorisation{By: "owner@example.test", At: now.Add(-time.Hour), Document: "TEST-1"},
		NotBefore:     now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
	}
	payload, err := json.Marshal(sc)
	if err != nil {
		t.Fatal(err)
	}
	f.core.SetScopes(payload)

	log := &logBuffer{}
	rt, err := newEnrolledRuntime(f.getenv, platform.Config{}, slog.New(slog.NewJSONHandler(log, nil)), f.deps())
	if err != nil {
		t.Fatal(err)
	}
	rt.loadMode(context.Background())
	if err := rt.scopes.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	rt.sched.tick(context.Background())
	settle(t, rt.sched)
	if conns.Load() != 0 {
		t.Fatalf("%d connections: a private address must be refused when the line cannot be read", conns.Load())
	}
	assertNoLineOffered(t, log)
}

// TestScopeFilePathLogsMissingAllowLine: when MEISCOPE_INTERNAL_ALLOW is not
// set, the scope-file path logs one start message naming the setting.
func TestScopeFilePathLogsMissingAllowLine(t *testing.T) {
	f := newProbeFixture(t)
	f.writeScope(t, 1, nil)
	log := &logBuffer{}
	s, err := newProbeSchedule(f.env(nil), inMode(privacy.Full()), nil, io.Discard, slog.New(slog.NewJSONHandler(log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if s == nil {
		t.Fatal("nil schedule")
	}
	if n := log.count(t, "WARN", allowMissingMessage); n != 1 {
		t.Fatalf("the missing allow line was logged %d times, want once:\n%s", n, log.String())
	}
}

// TestInternalAllowWrongBlockContentHiddenInBothLogModes: the content of a wrong
// block never reaches the log in either mode; only the entry number does.
func TestInternalAllowWrongBlockContentHiddenInBothLogModes(t *testing.T) {
	const bad = "10.0.0.0/7"
	// Full mode: the scope-file schedule names the entry, never the block.
	f := newProbeFixture(t)
	f.writeScope(t, 1, nil)
	log := &logBuffer{}
	if _, err := newProbeSchedule(f.env(map[string]string{envInternalAllow: "10.0.0.0/8," + bad}), inMode(privacy.Full()), nil, io.Discard, slog.New(slog.NewJSONHandler(log, nil))); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "entry 2") || strings.Contains(log.String(), bad) {
		t.Fatalf("full mode: %s", log.String())
	}
	// Metadata-only mode: the enrolled service names the entry, never the block.
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	ef := newEnrolledFixture(t, clk, 0)
	ef.env[envInternalAllow] = "10.0.0.0/8," + bad
	mlog := &logBuffer{}
	if _, err := newEnrolledRuntime(ef.getenv, platform.Config{}, slog.New(privacy.NewLogHandler(slog.NewJSONHandler(mlog, nil), func() privacy.Policy { return hashingPolicy(t) }, errorText)), ef.deps()); err != nil {
		t.Fatalf("an unreadable allow line ended the service: %v", err)
	}
	if !strings.Contains(mlog.String(), "entry 2") || strings.Contains(mlog.String(), bad) {
		t.Fatalf("metadata-only mode: %s", mlog.String())
	}
}

// TestStatusShowsInternalAllowUnreadable: GET /status answers with
// "internal_allow": "unreadable" when the allow line cannot be read.
func TestStatusShowsInternalAllowUnreadable(t *testing.T) {
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	f.env[envInternalAllow] = "10.0.0.0/8,not-an-address"
	rt, err := newEnrolledRuntime(f.getenv, platform.Config{}, slog.New(slog.NewJSONHandler(&logBuffer{}, nil)), f.deps())
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	rt.handler(platform.HealthHandler()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status", http.NoBody))
	if !strings.Contains(rec.Body.String(), `"internal_allow": "unreadable"`) {
		t.Fatalf("/status does not say the allow line is unreadable: %s", rec.Body.String())
	}
}

// TestStatusShowsInternalAllowMissing: GET /status answers with
// "internal_allow": "missing" when MEISCOPE_INTERNAL_ALLOW is not set.
func TestStatusShowsInternalAllowMissing(t *testing.T) {
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	rt, err := newEnrolledRuntime(f.getenv, platform.Config{}, slog.New(slog.NewJSONHandler(&logBuffer{}, nil)), f.deps())
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	rt.handler(platform.HealthHandler()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status", http.NoBody))
	if !strings.Contains(rec.Body.String(), `"internal_allow": "missing"`) {
		t.Fatalf("/status does not say the allow line is missing: %s", rec.Body.String())
	}
}
