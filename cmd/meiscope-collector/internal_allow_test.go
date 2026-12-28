package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/privateranges"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/submit"
	"github.com/uvamai/meiscope-collector/pkg/probe"
)

// TestInternalAllowUnreadableDoesNotStopTheSchedule: an allow line that cannot
// be read does not stop the scope-file schedule (unlike a deny line): public
// targets still run, only private ones are refused, and the log names the
// setting and the bad entry, never its content.
func TestInternalAllowUnreadableDoesNotStopTheSchedule(t *testing.T) {
	f := newProbeFixture(t)
	f.writeScope(t, 1, nil)
	for _, bad := range []string{"not-an-address", "10.0.0.0/33", "10.0.0.0/8,", "a b", "8.8.8.8"} {
		log := &logBuffer{}
		s, err := newProbeSchedule(f.env(map[string]string{envInternalAllow: bad}), inMode(privacy.Full()), nil, io.Discard, slog.New(slog.NewJSONHandler(log, nil)))
		if err != nil {
			t.Errorf("allow %q: got error %v, want no error (only private targets are refused)", bad, err)
			continue
		}
		if s == nil {
			t.Errorf("allow %q: nil schedule", bad)
			continue
		}
		if !strings.Contains(log.String(), allowUnreadableMessage) {
			t.Errorf("allow %q: log does not report the allow line: %s", bad, log.String())
		}
	}
	// The error names which entry is bad, never its content.
	log := &logBuffer{}
	if _, err := newProbeSchedule(f.env(map[string]string{envInternalAllow: "10.0.0.0/8,not-an-address"}), inMode(privacy.Full()), nil, io.Discard, slog.New(slog.NewJSONHandler(log, nil))); err != nil {
		t.Errorf("allow with a bad second entry: %v, want no error", err)
	}
	if !strings.Contains(log.String(), "entry 2") {
		t.Errorf("the log does not name the bad entry: %s", log.String())
	}
	if strings.Contains(log.String(), "not-an-address") {
		t.Errorf("the log shows the entry's content: %s", log.String())
	}
}

// TestEnrolledInternalAllowUnreadable: an unreadable allow line must not end the
// enrolled service. It keeps running (renews its certificate and fetches
// scopes), private targets are refused, public targets still run, /status says
// internal_allow is unreadable and does not set blocked, and the log names the
// bad entry without its content.
func TestEnrolledInternalAllowUnreadable(t *testing.T) {
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	f.env[envInternalAllow] = "10.0.0.0/8,not-an-address"
	log := &logBuffer{}
	rt, err := newEnrolledRuntime(f.getenv, platform.Config{}, slog.New(slog.NewJSONHandler(log, nil)), f.deps())
	if err != nil {
		t.Fatalf("an unreadable allow line ended the service: %v", err)
	}
	// Take the lock and load the mode, as run does, so that nothing else blocks.
	l, enrolled, err := shareMode(context.Background(), rt.store.Dir(), statedir.LockWait)
	if err != nil || !enrolled {
		t.Fatalf("shareMode: %v (enrolled %v)", err, enrolled)
	}
	rt.mode = l
	t.Cleanup(func() { giveBack(l) })
	if !rt.loadMode(context.Background()) {
		t.Fatal("the mode could not be loaded")
	}

	// Scans are not refused as a whole: the schedule still offers the scope.
	f.core.SetScopes(corePayload(t, "scope-a", 1, clk.Now()))
	if err := rt.scopes.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if signed, err := rt.sched.source(); err != nil || len(signed) != 1 {
		t.Fatalf("schedule offers %d scopes, %v: scanning must not be refused as a whole", len(signed), err)
	}
	st := rt.status()
	if st.Blocked != "" {
		t.Fatalf("blocked %q, want empty (public targets still run)", st.Blocked)
	}
	if st.InternalAllow != internalAllowUnreadable {
		t.Fatalf("internal_allow %q, want %q", st.InternalAllow, internalAllowUnreadable)
	}

	// The certificate is still renewed and scopes are still fetched.
	if n := f.core.Requests(submit.ScopesPath); n == 0 {
		t.Fatal("no scopes were fetched")
	}
	clk.Advance(rt.store.RenewAt().Sub(clk.Now()))
	if _, err := rt.renewer.Step(context.Background()); err != nil || rt.renewer.Status().LastRenewed.IsZero() {
		t.Fatalf("not renewed: %v, %+v", err, rt.renewer.Status())
	}

	// The log says the allow line is the problem and names the bad entry.
	if n := log.count(t, "ERROR", allowUnreadableMessage); n != 1 {
		t.Fatalf("the allow line was reported %d times, want once", n)
	}
	if !strings.Contains(log.String(), "entry 2") {
		t.Fatalf("the log does not name the bad entry: %s", log.String())
	}
	if strings.Contains(log.String(), "not-an-address") {
		t.Fatalf("the log shows the entry's content: %s", log.String())
	}
}

// TestEnrolledInternalAllowUnreadableInMetadataOnlyMode: in metadata-only mode
// the log still says the allow line is the problem and which entry is bad,
// never the entry's content.
func TestEnrolledInternalAllowUnreadableInMetadataOnlyMode(t *testing.T) {
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	f.env[envInternalAllow] = "10.0.0.0/8,not-an-address"
	log := &logBuffer{}
	_, err := newEnrolledRuntime(f.getenv, platform.Config{}, slog.New(privacy.NewLogHandler(slog.NewJSONHandler(log, nil), func() privacy.Policy { return hashingPolicy(t) }, errorText)), f.deps())
	if err != nil {
		t.Fatalf("an unreadable allow line ended the service: %v", err)
	}
	if !strings.Contains(log.String(), "entry 2") || strings.Contains(log.String(), "not-an-address") {
		t.Fatalf("metadata-only log does not name the bad entry without its content: %s", log.String())
	}
}

// TestEnrolledInternalAllowMissing: when MEISCOPE_INTERNAL_ALLOW is not set,
// the service logs one message at the start naming the setting, and /status
// says internal_allow is missing (public targets still run, private ones are
// refused).
func TestEnrolledInternalAllowMissing(t *testing.T) {
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	log := &logBuffer{}
	rt, err := newEnrolledRuntime(f.getenv, platform.Config{}, slog.New(slog.NewJSONHandler(log, nil)), f.deps())
	if err != nil {
		t.Fatalf("a missing allow line ended the service: %v", err)
	}
	if st := rt.status(); st.InternalAllow != internalAllowMissing {
		t.Fatalf("internal_allow %q, want %q", st.InternalAllow, internalAllowMissing)
	}
	if n := log.count(t, "WARN", allowMissingMessage); n != 1 {
		t.Fatalf("the missing allow line was logged %d times, want once:\n%s", n, log.String())
	}
}

// useLoopbackPrivateRanges points the internal allow list's private ranges at
// loopback for the rest of the test, so a test can use a loopback listener as a
// private target without dialling a real private network. It is restored at the
// end of the test.
func useLoopbackPrivateRanges(t *testing.T) {
	t.Helper()
	privateranges.SetForTest([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
	t.Cleanup(func() { privateranges.SetForTest(nil) })
}

// The allow setting must reach the runner through each path that wires it in.
// Each test below lists a private target the allow list does not cover and one
// it does, so a cut anywhere in the wiring fails: the listed target is
// contacted on a loopback listener, the unlisted one is refused with zero
// connections, and the offered line holds the setting's entries.

// TestInternalAllowWiredThroughTheScopeFilePath: the setting reaches the runner
// through newProbeSchedule, from the environment to a listed address let
// through and an unlisted one refused.
func TestInternalAllowWiredThroughTheScopeFilePath(t *testing.T) {
	useLoopbackPrivateRanges(t)
	f := newProbeFixture(t)
	f.writeScope(t, 1, func(sc *scope.Scope) {
		sc.Targets = []scope.Target{
			{Host: "127.0.0.1", Port: f.port, Protocol: scope.ProtocolTLS},
			{Host: "127.0.0.2", Port: f.port, Protocol: scope.ProtocolTLS},
		}
		sc.NamesByIP = map[string][]string{"127.0.0.1": {"www.example.test"}}
	})
	log := &logBuffer{}
	s, err := newProbeSchedule(f.env(map[string]string{envInternalAllow: "127.0.0.1"}), inMode(privacy.Full()), nil, io.Discard, slog.New(slog.NewJSONHandler(log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	s.tick(context.Background())
	s.wg.Wait()
	if f.conns.Load() != 1 {
		t.Fatalf("%d connections: want the listed 127.0.0.1 contacted and the unlisted 127.0.0.2 refused", f.conns.Load())
	}
	if n := log.count(t, "WARN", "private addresses not scanned: not on MEISCOPE_INTERNAL_ALLOW"); n != 1 {
		t.Fatalf("%d allow summary lines, want 1:\n%s", n, log.String())
	}
	if !strings.Contains(log.String(), "MEISCOPE_INTERNAL_ALLOW='127.0.0.1/32,127.0.0.2'") {
		t.Fatalf("the offered line does not hold the setting's entry and the refused address:\n%s", log.String())
	}
}

// TestInternalAllowWiredThroughTheSchedule: the allow argument of newSchedule
// reaches the runner, to a listed address let through and an unlisted one
// refused.
func TestInternalAllowWiredThroughTheSchedule(t *testing.T) {
	useLoopbackPrivateRanges(t)
	f := newProbeFixture(t)
	f.writeScope(t, 1, func(sc *scope.Scope) {
		sc.Targets = []scope.Target{
			{Host: "127.0.0.1", Port: f.port, Protocol: scope.ProtocolTLS},
			{Host: "127.0.0.2", Port: f.port, Protocol: scope.ProtocolTLS},
		}
		sc.NamesByIP = map[string][]string{"127.0.0.1": {"www.example.test"}}
	})
	allow, err := probe.ParseInternalAllow("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	tr, err := scope.LoadTracker("")
	if err != nil {
		t.Fatal(err)
	}
	log := &logBuffer{}
	s := newSchedule(scopeFileSource(f.scopeFile), func() (scope.Keyring, error) { return loadKeyring(f.keysFile) }, tr, slog.New(slog.NewJSONHandler(log, nil)), nil, allow, false)
	s.submit = func(context.Context, []submit.Observation) error { return nil }
	s.tick(context.Background())
	s.wg.Wait()
	if f.conns.Load() != 1 {
		t.Fatalf("%d connections: want the listed 127.0.0.1 contacted and the unlisted 127.0.0.2 refused", f.conns.Load())
	}
	if n := log.count(t, "WARN", "private addresses not scanned: not on MEISCOPE_INTERNAL_ALLOW"); n != 1 {
		t.Fatalf("%d allow summary lines, want 1:\n%s", n, log.String())
	}
	if !strings.Contains(log.String(), "MEISCOPE_INTERNAL_ALLOW='127.0.0.1/32,127.0.0.2'") {
		t.Fatalf("the offered line does not hold the setting's entry and the refused address:\n%s", log.String())
	}
}

// TestInternalAllowWiredThroughTheEnrolledPath: the setting reaches the runner
// through newEnrolledRuntime, to a listed address let through and an unlisted
// one refused.
func TestInternalAllowWiredThroughTheEnrolledPath(t *testing.T) {
	useLoopbackPrivateRanges(t)
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	f.env[envInternalAllow] = "127.0.0.1"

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
			{Host: "127.0.0.2", Port: ln.Addr().(*net.TCPAddr).Port, Protocol: scope.ProtocolTLS},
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
	if conns.Load() != 1 {
		t.Fatalf("%d connections: want the listed 127.0.0.1 contacted and the unlisted 127.0.0.2 refused", conns.Load())
	}
	if n := log.count(t, "WARN", "private addresses not scanned: not on MEISCOPE_INTERNAL_ALLOW"); n != 1 {
		t.Fatalf("%d allow summary lines, want 1:\n%s", n, log.String())
	}
	if !strings.Contains(log.String(), "MEISCOPE_INTERNAL_ALLOW='127.0.0.1/32,127.0.0.2'") {
		t.Fatalf("the offered line does not hold the setting's entry and the refused address:\n%s", log.String())
	}
}
