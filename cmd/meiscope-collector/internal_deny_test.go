package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/submit"
	"github.com/uvamai/meiscope-collector/pkg/probe"
)

// TestInternalDenyUnreadableRefusesToScan: a deny line that cannot be read
// stops the schedule before any scan, for the scope-file path; an empty line
// means no extra rule.
func TestInternalDenyUnreadableRefusesToScan(t *testing.T) {
	f := newProbeFixture(t)
	f.writeScope(t, 1, nil)
	for _, bad := range []string{"not-an-address", "10.0.0.0/33", "10.0.0.0/8,", "a b"} {
		if _, err := newProbeSchedule(f.env(map[string]string{envInternalDeny: bad}), inMode(privacy.Full()), nil, io.Discard, quietLog()); err == nil ||
			!strings.Contains(err.Error(), envInternalDeny) {
			t.Errorf("deny %q: got %v, want an error naming %s", bad, err, envInternalDeny)
		}
	}
	// The error names which entry is bad, so the operator can fix the line.
	_, err := newProbeSchedule(f.env(map[string]string{envInternalDeny: "10.0.0.0/8,not-an-address"}), inMode(privacy.Full()), nil, io.Discard, quietLog())
	if err == nil || !strings.Contains(err.Error(), "entry 2") {
		t.Errorf("deny with a bad second entry: %v, want an error naming entry 2", err)
	}
	// Empty or blank is no rule; a valid list is accepted.
	for _, ok := range []string{"", "  ", "127.0.0.0/8"} {
		if _, err := newProbeSchedule(f.env(map[string]string{envInternalDeny: ok}), inMode(privacy.Full()), nil, io.Discard, quietLog()); err != nil {
			t.Errorf("deny %q: %v", ok, err)
		}
	}
}

// TestEnrolledInternalDenyUnreadable: an unreadable deny line must not end the
// enrolled service. It keeps running (renews its certificate and fetches
// scopes), but every scan is refused as a whole, /status says "deny_line", and
// the log names the bad entry without its content.
func TestEnrolledInternalDenyUnreadable(t *testing.T) {
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	f.env[envInternalDeny] = "10.0.0.0/8,not-an-address"
	log := &logBuffer{}
	rt, err := newEnrolledRuntime(f.getenv, platform.Config{}, slog.New(slog.NewJSONHandler(log, nil)), f.deps())
	if err != nil {
		t.Fatalf("an unreadable deny line ended the service: %v", err)
	}
	// Take the lock and load the mode, as run does, so that the deny line is
	// the only reason nothing is scanned.
	l, enrolled, err := shareMode(context.Background(), rt.store.Dir(), statedir.LockWait)
	if err != nil || !enrolled {
		t.Fatalf("shareMode: %v (enrolled %v)", err, enrolled)
	}
	rt.mode = l
	t.Cleanup(func() { giveBack(l) })
	if !rt.loadMode(context.Background()) {
		t.Fatal("the mode could not be loaded")
	}

	// Nothing is scanned: the schedule offers no scope while the deny line is
	// unreadable.
	f.core.SetScopes(corePayload(t, "scope-a", 1, clk.Now()))
	if err := rt.scopes.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if signed, err := rt.sched.source(); err != nil || len(signed) != 0 {
		t.Fatalf("schedule offers %d scopes, %v: scanning must be refused as a whole", len(signed), err)
	}
	if st := rt.status(); st.Blocked != blockedByDeny {
		t.Fatalf("blocked %q, want %q", st.Blocked, blockedByDeny)
	}

	// The certificate is still renewed and scopes are still fetched.
	if n := f.core.Requests(submit.ScopesPath); n == 0 {
		t.Fatal("no scopes were fetched")
	}
	clk.Advance(rt.store.RenewAt().Sub(clk.Now()))
	if _, err := rt.renewer.Step(context.Background()); err != nil || rt.renewer.Status().LastRenewed.IsZero() {
		t.Fatalf("not renewed: %v, %+v", err, rt.renewer.Status())
	}

	// The log says the deny line is the problem and names the bad entry. CT is
	// off in this fixture, so the message does not say that CT is polled.
	if n := log.count(t, "ERROR", blockedByDenyNoCTMessage); n != 1 {
		t.Fatalf("the deny line was reported %d times, want once", n)
	}
	if !strings.Contains(log.String(), "entry 2") {
		t.Fatalf("the log does not name the bad entry: %s", log.String())
	}
	if strings.Contains(log.String(), "not-an-address") {
		t.Fatalf("the log shows the entry's content: %s", log.String())
	}
}

// TestEnrolledInternalDenyUnreadableInMetadataOnlyMode: in metadata-only mode
// the log still says the deny line is the problem and which entry is bad,
// never the entry's content.
func TestEnrolledInternalDenyUnreadableInMetadataOnlyMode(t *testing.T) {
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	f.env[envInternalDeny] = "10.0.0.0/8,not-an-address"
	log := &logBuffer{}
	_, err := newEnrolledRuntime(f.getenv, platform.Config{}, slog.New(privacy.NewLogHandler(slog.NewJSONHandler(log, nil), func() privacy.Policy { return hashingPolicy(t) }, errorText)), f.deps())
	if err != nil {
		t.Fatalf("an unreadable deny line ended the service: %v", err)
	}
	if !strings.Contains(log.String(), "entry 2") || strings.Contains(log.String(), "not-an-address") {
		t.Fatalf("metadata-only log does not name the bad entry without its content: %s", log.String())
	}
}

// The deny setting must have an effect through each path that wires it into a
// runner, and every entry of a list must count. Each test below lists a target
// that is covered only by the SECOND entry of the deny list, so it fails both
// when the setting is ignored and when only the first entry is read.

// TestInternalDenyWiredThroughTheScopeFilePath: the setting reaches the runner
// through newProbeSchedule, from the environment to zero connections.
func TestInternalDenyWiredThroughTheScopeFilePath(t *testing.T) {
	f := newProbeFixture(t)
	f.writeScope(t, 1, nil)
	s, err := newProbeSchedule(f.env(map[string]string{envInternalDeny: "203.0.113.0/24,127.0.0.1"}), inMode(privacy.Full()), nil, io.Discard, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	s.tick(context.Background())
	s.wg.Wait()
	if f.conns.Load() != 0 {
		t.Fatalf("%d connections to a denied target", f.conns.Load())
	}
}

// TestInternalDenyWiredThroughTheSchedule: the deny argument of newSchedule
// reaches the runner, to zero connections.
func TestInternalDenyWiredThroughTheSchedule(t *testing.T) {
	f := newProbeFixture(t)
	f.writeScope(t, 1, nil)
	d, err := probe.ParseDeny("203.0.113.0/24,127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	tr, err := scope.LoadTracker("")
	if err != nil {
		t.Fatal(err)
	}
	s := newSchedule(scopeFileSource(f.scopeFile), func() (scope.Keyring, error) { return loadKeyring(f.keysFile) }, tr, quietLog(), d, nil, false)
	s.submit = func(context.Context, []submit.Observation) error { return nil }
	s.tick(context.Background())
	s.wg.Wait()
	if f.conns.Load() != 0 {
		t.Fatalf("%d connections to a denied target", f.conns.Load())
	}
}

// TestInternalDenyWiredThroughTheEnrolledPath: the setting reaches the runner
// through newEnrolledRuntime, to zero connections.
func TestInternalDenyWiredThroughTheEnrolledPath(t *testing.T) {
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	f.env[envInternalDeny] = "203.0.113.0/24,127.0.0.1"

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
		Targets:       []scope.Target{{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Protocol: scope.ProtocolTLS}},
		Policy:        scope.ScanPolicy{RatePer24: 5, Burst: 5, ConnectTimeoutSeconds: 2, CanaryPercent: 100},
		Authorisation: scope.Authorisation{By: "owner@example.test", At: now.Add(-time.Hour), Document: "TEST-1"},
		NotBefore:     now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
	}
	payload, err := json.Marshal(sc)
	if err != nil {
		t.Fatal(err)
	}
	f.core.SetScopes(payload)

	rt, err := newEnrolledRuntime(f.getenv, platform.Config{}, quietLog(), f.deps())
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
		t.Fatalf("%d connections to a denied target", conns.Load())
	}
}

// TestBlockedWithAnOrderLockModeAndDeny: when the service cannot take its lock
// because it already holds a later one, /status names the lock first, whatever
// the mode and the deny line say too.
func TestBlockedWithAnOrderLockModeAndDeny(t *testing.T) {
	clk := clock.NewManual(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	f.env[envPrivacyMode] = modeMetadataOnly
	f.env[envInternalDeny] = "10.0.0.0/8,not-an-address"
	log := &logBuffer{}
	rt, err := newEnrolledRuntime(f.getenv, platform.Config{}, slog.New(slog.NewJSONHandler(log, nil)), f.deps())
	if err != nil {
		t.Fatal(err)
	}
	if rt.loadMode(context.Background()) { // the mode is read and fails too
		t.Fatal("the mode was loaded in metadata-only mode without its key")
	}
	d, err := statedir.Open(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	later, err := d.Lock(context.Background(), statedir.IdentityLock, statedir.Exclusive, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = later.Unlock() }()
	runUntilTheEnd(t, rt)
	waitSleepers(t, clk, 2) // the renewer and the wait for the lock
	if st := rt.status(); st.Blocked != blockedByLock {
		t.Fatalf("blocked %q, want %q", st.Blocked, blockedByLock)
	}
	if rt.hasMode() {
		t.Fatal("the service took the lock in the wrong order")
	}
}

// TestDenyLineBlocksOnlyTheProbe: with a deny line set, the schedule probes
// nothing, but CT polling and scope fetching go on.
func TestDenyLineBlocksOnlyTheProbe(t *testing.T) {
	clk := clock.NewManual(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	cs, _ := fakeCTServices(t)
	f.env[envCTInterval] = "1h"
	f.env["MEISCOPE_CT_CERTSPOTTER_URL"], f.env["MEISCOPE_CT_CRTSH_FALLBACK"] = cs.URL, "false"
	f.env[envInternalDeny] = "10.0.0.0/8,not-an-address"
	f.core.Submit.SetDomains("owned.example")
	f.core.SetScopes(corePayload(t, "scope-a", 1, clk.Now()))
	log := &logBuffer{}
	rt, err := newEnrolledRuntime(f.getenv, platform.Config{}, slog.New(slog.NewJSONHandler(log, nil)), f.deps())
	if err != nil {
		t.Fatal(err)
	}
	runUntilTheEnd(t, rt)
	waitSleepers(t, clk, 3) // the renewer, the scopes and CT
	if st := rt.status(); st.Blocked != blockedByDeny {
		t.Fatalf("blocked %q, want %q", st.Blocked, blockedByDeny)
	}
	if signed, err := rt.sched.source(); err != nil || len(signed) != 0 {
		t.Fatalf("schedule offers %d scopes, %v: probing must be blocked", len(signed), err)
	}
	if n := f.core.Requests(submit.OwnedDomainsPath); n == 0 {
		t.Fatal("CT polling stopped with the deny line")
	}
	if n := f.core.Requests(submit.ScopesPath); n == 0 {
		t.Fatal("scope fetch stopped with the deny line")
	}
	if st := rt.status(); !st.CT.Enabled {
		t.Fatalf("CT status %+v, want CT polling enabled", st.CT)
	}
	if !strings.Contains(blockedByDenyMessage, "CT") || !strings.Contains(blockedByDenyMessage, "still polled") {
		t.Fatalf("the message about the deny line does not say that CT polling continues: %s", blockedByDenyMessage)
	}
}

// TestDenyLineMessageWithoutCT: with MEISCOPE_CT_INTERVAL=off the message about
// an unreadable deny line does not say that CT is still polled.
func TestDenyLineMessageWithoutCT(t *testing.T) {
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	f.env[envCTInterval] = "off"
	f.env[envInternalDeny] = "10.0.0.0/8,not-an-address"
	log := &logBuffer{}
	rt, err := newEnrolledRuntime(f.getenv, platform.Config{}, slog.New(slog.NewJSONHandler(log, nil)), f.deps())
	if err != nil {
		t.Fatalf("an unreadable deny line ended the service: %v", err)
	}
	if rt.ctPoll != nil {
		t.Fatal("CT polling is on")
	}
	if n := log.count(t, "ERROR", blockedByDenyNoCTMessage); n != 1 {
		t.Fatalf("the deny line was reported %d times with the no-CT text, want once", n)
	}
	if strings.Contains(blockedByDenyNoCTMessage, "CT") {
		t.Fatalf("the no-CT message still mentions CT: %s", blockedByDenyNoCTMessage)
	}
}
