package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/runner"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// logBuffer collects the JSON log of a runtime under test.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// count is the number of log lines at level whose message is msg.
func (l *logBuffer) count(t *testing.T, level, msg string) int {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, line := range strings.Split(strings.TrimSpace(l.b.String()), "\n") {
		if line == "" {
			continue
		}
		var rec struct {
			Level string `json:"level"`
			Msg   string `json:"msg"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if rec.Level == level && rec.Msg == msg {
			n++
		}
	}
	return n
}

const recoveredMessage = "the core accepts this collector's certificate again: scanning and sending resume"

// refusedFixture is an enrolled runtime on a fake clock, holding scope-a,
// with its log captured, fake runs and CT polling of a counting CT service.
type refusedFixture struct {
	*enrolledFixture
	clk    *clock.Fake
	rt     *enrolledRuntime
	runs   *fakeRuns
	log    *logBuffer
	ctHits *atomic.Int64
}

func newRefusedFixture(t *testing.T) *refusedFixture {
	t.Helper()
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	f := &refusedFixture{enrolledFixture: newEnrolledFixture(t, clk, 0), clk: clk, runs: newFakeRuns(), log: &logBuffer{}, ctHits: &atomic.Int64{}}
	// A valid allow line keeps the missing-line warning out of these tests: they
	// are about the core's refusal, not the allow line.
	f.env[envInternalAllow] = "10.0.0.0/8"
	ctService := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f.ctHits.Add(1)
		_, _ = w.Write([]byte("[]"))
	}))
	t.Cleanup(ctService.Close)
	f.env[envCTInterval] = "1h"
	f.env["MEISCOPE_CT_CERTSPOTTER_URL"] = ctService.URL
	f.env["MEISCOPE_CT_CRTSH_FALLBACK"] = "false"
	f.core.Submit.SetDomains("owned.example")
	rt, err := newEnrolledRuntime(f.getenv, platform.Config{}, slog.New(slog.NewJSONHandler(f.log, nil)), f.deps())
	if err != nil {
		t.Fatal(err)
	}
	rt.loadMode(context.Background()) // as run does when it has the lock
	f.rt = rt
	rt.sched.runFn = f.runs.run
	f.core.SetScopes(corePayload(t, "scope-a", 1, clk.Now()))
	if err := rt.scopes.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	return f
}

// fetch runs one scope refresh and reports whether it succeeded.
func (f *refusedFixture) fetch() bool { return f.rt.scopes.Refresh(context.Background()) == nil }

// wantNormal fails unless the collector works as usual: certificate state
// want, scope-a held, no refusal logged.
func (f *refusedFixture) wantNormal(t *testing.T, want string) {
	t.Helper()
	st := f.rt.status()
	if st.Certificate.State != want || !st.Certificate.RefusedSince.IsZero() {
		t.Fatalf("certificate %+v, want state %s and no refusal", st.Certificate, want)
	}
	if st.Scopes.Count != 1 || len(f.rt.scopes.Signed()) != 1 {
		t.Fatalf("scopes %+v: the held scope must stay", st.Scopes)
	}
	if n := f.log.count(t, "ERROR", refusedMessage); n != 0 {
		t.Fatalf("the refusal was logged %d times", n)
	}
}

// TestEnrolledRefusedByTheCoreStopsAndRecovers: a collector that the core
// answers 401 (revoked or retired in the portal) used to keep probing its
// last good scopes and show certificate "valid" (COL-C). Once the refusal is
// confirmed it drops its scopes, probes and polls nothing, says so once, and
// keeps asking; the first fetch that succeeds restores it.
func TestEnrolledRefusedByTheCoreStopsAndRecovers(t *testing.T) {
	f := newRefusedFixture(t)
	rt, ctx := f.rt, context.Background()
	rt.sched.tick(ctx)
	expect(t, f.runs.started, "scope-a@1")
	if err := rt.pollCT(ctx); err != nil {
		t.Fatal(err)
	}
	ctBefore, domainsBefore := f.ctHits.Load(), f.core.Requests(submit.OwnedDomainsPath)
	if ctBefore == 0 || domainsBefore != 1 {
		t.Fatalf("CT was not polled before the refusal: %d CT requests, %d owned-domains requests", ctBefore, domainsBefore)
	}

	// The first 401 is not acted on.
	f.core.Fail(submit.ScopesPath, http.StatusUnauthorized)
	firstRefusal := f.clk.Now()
	if f.fetch() {
		t.Fatal("the fetch should have been refused")
	}
	f.wantNormal(t, "valid")
	// Nor is a second one sooner than a refresh interval after the first.
	f.clk.Advance(rt.refresh - time.Second)
	if f.fetch() {
		t.Fatal("the fetch should have been refused")
	}
	f.wantNormal(t, "valid")
	rt.sched.tick(ctx)
	wantRunning(t, rt.sched, 1)

	// A refusal a refresh interval after the first, with the same
	// certificate, is confirmed.
	f.clk.Advance(time.Second)
	if f.fetch() {
		t.Fatal("the fetch should have been refused")
	}
	st := rt.status()
	if st.Certificate.State != "refused" || !st.Certificate.RefusedSince.Equal(firstRefusal) {
		t.Fatalf("certificate %+v, want refused since %s", st.Certificate, firstRefusal)
	}
	if st.Scopes.Count != 0 || len(rt.scopes.Signed()) != 0 || st.Scopes.Stopped != "" {
		t.Fatalf("scopes %+v: they must be dropped, and the set not stopped for good", st.Scopes)
	}
	// The run in progress is cancelled at the next tick and nothing starts.
	rt.sched.tick(ctx)
	expect(t, f.runs.cancelled, "scope-a@1")
	settle(t, rt.sched)
	rt.sched.tick(ctx)
	if p := rt.status().Probing; p.Scopes != 0 || p.Running != 0 {
		t.Fatalf("probing %+v after the refusal", p)
	}
	select {
	case got := <-f.runs.started:
		t.Fatalf("%s started while the core refuses the collector", got)
	default:
	}
	// CT: nothing is asked of the core or of a public CT service.
	if err := rt.pollCT(ctx); err != nil {
		t.Fatal(err)
	}
	if c, d := f.ctHits.Load(), f.core.Requests(submit.OwnedDomainsPath); c != ctBefore || d != domainsBefore {
		t.Fatalf("CT polled for a refused collector: CT requests %d -> %d, owned-domains requests %d -> %d", ctBefore, c, domainsBefore, d)
	}
	if n := len(f.core.Submit.Batches()); n != 0 {
		t.Fatalf("%d batches submitted", n)
	}

	// It keeps asking at the refresh interval, and says so only once.
	asked := f.core.Requests(submit.ScopesPath)
	for range 3 {
		if w := rt.scopes.Wait(rt.refresh); w > rt.refresh {
			t.Fatalf("next fetch in %s, later than the refresh interval", w)
		}
		f.clk.Advance(rt.refresh)
		if f.fetch() {
			t.Fatal("the fetch should have been refused")
		}
	}
	if n := f.core.Requests(submit.ScopesPath); n != asked+3 {
		t.Fatalf("%d scope fetches while refused, want %d", n-asked, 3)
	}
	if n := f.log.count(t, "ERROR", refusedMessage); n != 1 {
		t.Fatalf("the refusal was logged %d times, want once", n)
	}
	if st := rt.status().Certificate; st.State != "refused" || !st.RefusedSince.Equal(firstRefusal) {
		t.Fatalf("certificate %+v", st)
	}

	// /healthz still answers; /status says refused, and since when.
	h := rt.handler(platform.HealthHandler())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", http.NoBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz answered %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status", http.NoBody))
	var got struct {
		Enrolled    bool `json:"enrolled"`
		Certificate struct {
			State        string    `json:"state"`
			RefusedSince time.Time `json:"refused_since"`
			NotAfter     time.Time `json:"not_after"`
		} `json:"certificate"`
		Scopes struct {
			Count     int    `json:"count"`
			LastError string `json:"last_error"`
		} `json:"scopes"`
		Probing struct {
			State   string `json:"state"`
			Scopes  int    `json:"scopes"`
			Running int    `json:"running"`
		} `json:"probing"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("status %d %s: %v", rec.Code, rec.Body.String(), err)
	}
	if !got.Enrolled || got.Certificate.State != "refused" || !got.Certificate.RefusedSince.Equal(firstRefusal) || got.Certificate.NotAfter.IsZero() ||
		got.Scopes.Count != 0 || !strings.Contains(got.Scopes.LastError, "HTTP 401") || got.Probing.Scopes != 0 || got.Probing.Running != 0 {
		t.Fatalf("status %s", rec.Body.String())
	}

	// The collector is restored at the core: the next fetch brings it back.
	f.core.Fail(submit.ScopesPath, 0)
	f.clk.Advance(rt.refresh)
	if !f.fetch() {
		t.Fatal("the fetch should have succeeded")
	}
	f2 := rt.status()
	if f2.Certificate.State != "valid" || !f2.Certificate.RefusedSince.IsZero() || f2.Scopes.Count != 1 {
		t.Fatalf("status after recovery %+v", f2)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status", http.NoBody))
	if strings.Contains(rec.Body.String(), "refused_since") {
		t.Fatalf("refused_since still shown after recovery: %s", rec.Body.String())
	}
	if n := f.log.count(t, "INFO", recoveredMessage); n != 1 {
		t.Fatalf("the recovery was logged %d times, want once", n)
	}
	tickUntil(ctx, t, rt.sched, f.runs.started, "scope-a@1")
	if err := rt.pollCT(ctx); err != nil {
		t.Fatal(err)
	}
	if c, d := f.ctHits.Load(), f.core.Requests(submit.OwnedDomainsPath); c == ctBefore || d != domainsBefore+1 {
		t.Fatalf("CT not polled after recovery: CT requests %d -> %d, owned-domains requests %d -> %d", ctBefore, c, domainsBefore, d)
	}
	// A later refusal needs confirming again.
	f.core.Fail(submit.ScopesPath, http.StatusUnauthorized)
	f.clk.Advance(rt.refresh)
	if f.fetch() {
		t.Fatal("the fetch should have been refused")
	}
	if st := rt.status(); st.Certificate.State != "valid" || st.Scopes.Count != 1 {
		t.Fatalf("one refusal after a recovery was acted on: %+v", st)
	}
	if n := f.log.count(t, "ERROR", refusedMessage); n != 1 {
		t.Fatalf("the refusal was logged %d times, want once", n)
	}
}

// TestEnrolledSingleRefusalThenSuccessChangesNothing: a 401 followed by a
// fetch that succeeds is forgotten, however often that happens.
func TestEnrolledSingleRefusalThenSuccessChangesNothing(t *testing.T) {
	f := newRefusedFixture(t)
	for range 4 {
		f.core.FailNext(submit.ScopesPath, http.StatusUnauthorized)
		f.clk.Advance(f.rt.refresh)
		if f.fetch() {
			t.Fatal("the fetch should have been refused")
		}
		f.wantNormal(t, "valid")
		f.clk.Advance(f.rt.refresh)
		if !f.fetch() {
			t.Fatal("the fetch should have succeeded")
		}
		f.wantNormal(t, "valid")
	}
	if n := f.log.count(t, "INFO", recoveredMessage); n != 0 {
		t.Fatalf("a recovery was logged %d times though the refusal was never confirmed", n)
	}
}

// TestEnrolledOtherFailuresAreNotARefusal: only 401 is the core's answer
// about the certificate. 403 (source_ip_not_allowed: the collector moved) and
// 503 keep the last good set, however long they last.
func TestEnrolledOtherFailuresAreNotARefusal(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			f := newRefusedFixture(t)
			f.core.Fail(submit.ScopesPath, status)
			for range 4 {
				if f.fetch() {
					t.Fatal("the fetch should have failed")
				}
				f.wantNormal(t, "valid")
				f.clk.Advance(f.rt.refresh)
			}
			// They do not confirm a single earlier 401 either, and do not make
			// the collector forget it: only a fetch that succeeds does.
			f.core.Fail(submit.ScopesPath, http.StatusUnauthorized)
			if f.fetch() {
				t.Fatal("the fetch should have been refused")
			}
			f.core.Fail(submit.ScopesPath, status)
			f.clk.Advance(f.rt.refresh)
			if f.fetch() {
				t.Fatal("the fetch should have failed")
			}
			f.wantNormal(t, "valid")
			f.core.Fail(submit.ScopesPath, http.StatusUnauthorized)
			if f.fetch() {
				t.Fatal("the fetch should have been refused")
			}
			if st := f.rt.status().Certificate; st.State != "refused" {
				t.Fatalf("certificate %+v: a second 401 a refresh interval after the first must be confirmed", st)
			}
		})
	}
}

// TestEnrolledRefusalOfASupersededCertificateIsNotConfirmed: the renewal
// race. A request sent with the old certificate is refused once the core has
// seen the renewed one; a refusal of the NEW certificate later is its first,
// not the confirmation of the old one's.
func TestEnrolledRefusalOfASupersededCertificateIsNotConfirmed(t *testing.T) {
	f := newRefusedFixture(t)
	rt, ctx := f.rt, context.Background()
	f.core.FailNext(submit.ScopesPath, http.StatusUnauthorized)
	if f.fetch() {
		t.Fatal("the fetch should have been refused")
	}
	gen := rt.store.Generation()
	f.clk.Advance(rt.store.RenewAt().Sub(f.clk.Now()))
	if _, err := rt.renewer.Step(ctx); err != nil || rt.store.Generation() == gen || f.core.Requests(enrol.CertificatePath) != 1 {
		t.Fatalf("not renewed: %v, generation %d -> %d", err, gen, rt.store.Generation())
	}
	f.core.Fail(submit.ScopesPath, http.StatusUnauthorized)
	secondRefusal := f.clk.Now()
	if f.fetch() {
		t.Fatal("the fetch should have been refused")
	}
	f.wantNormal(t, "valid")
	// The same certificate refused again a refresh interval later: confirmed.
	f.clk.Advance(rt.refresh)
	if f.fetch() {
		t.Fatal("the fetch should have been refused")
	}
	if st := rt.status().Certificate; st.State != "refused" || !st.RefusedSince.Equal(secondRefusal) {
		t.Fatalf("certificate %+v, want refused since %s", st, secondRefusal)
	}
}

// TestEnrolledRunNeverShowsCoreURLCredentials: an identity saved by an older
// version may hold a core URL with a user name and password. The start log
// line and GET /status show it without them (P38-1).
func TestEnrolledRunNeverShowsCoreURLCredentials(t *testing.T) {
	clk := clock.NewManual(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, time.Hour)
	meta := filepath.Join(f.dir, "identity.json")
	b, err := os.ReadFile(filepath.Clean(meta))
	if err != nil {
		t.Fatal(err)
	}
	withCreds := strings.Replace(f.core.URL, "https://", "https://operator:s3cret-value@", 1) + "/?key=s3cret-value"
	changed := bytes.Replace(b, []byte(`"`+f.core.URL+`"`), []byte(`"`+withCreds+`"`), 1)
	if bytes.Equal(changed, b) {
		t.Fatalf("the core URL is not in identity.json: %s", b)
	}
	if err := os.WriteFile(meta, changed, 0o600); err != nil { // #nosec G703 -- a test temp file
		t.Fatal(err)
	}
	log := &logBuffer{}
	rt, err := newEnrolledRuntime(f.getenv, platform.Config{}, slog.New(slog.NewJSONHandler(log, nil)), f.deps())
	if err != nil {
		t.Fatal(err)
	}
	if rt.store.CoreURL() != withCreds {
		t.Fatalf("stored core URL %q", rt.store.CoreURL())
	}
	clk.Advance(2 * time.Hour) // expired: run logs its start line and calls nothing
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); rt.run(ctx) }()
	waitSleepers(t, clk, 1)
	cancel()
	<-done
	rec := httptest.NewRecorder()
	rt.handler(platform.HealthHandler()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status", http.NoBody))
	redacted := strings.Replace(f.core.URL, "https://", "https://REDACTED@", 1) + "/"
	log.mu.Lock()
	logged := log.b.String()
	log.mu.Unlock()
	if !strings.Contains(logged, `"msg":"enrolled collector running"`) || !strings.Contains(logged, `"core_url":"`+redacted+`"`) {
		t.Fatalf("start log line without the redacted core URL %s:\n%s", redacted, logged)
	}
	if st := rt.status(); st.CoreURL != redacted {
		t.Fatalf("status core_url %q, want %q", st.CoreURL, redacted)
	}
	for name, out := range map[string]string{"log": logged, "/status": rec.Body.String()} {
		if strings.Contains(out, "s3cret-value") || strings.Contains(out, "operator") {
			t.Fatalf("%s shows the credentials of the core URL:\n%s", name, out)
		}
	}
}

// TestEnrolledRunDoesNotReadTheCABundle: once enrolled, the core is trusted
// through the bundle pinned in the state directory only. MEISCOPE_CA_BUNDLE
// is for the first contact by "enrol"; a file the service user cannot read
// (here: one that is not there) must not stop the service (INSTALL-4).
func TestEnrolledRunDoesNotReadTheCABundle(t *testing.T) {
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	f.env["MEISCOPE_CA_BUNDLE"] = filepath.Join(t.TempDir(), "unreadable", "core-ca.pem")
	deps := f.deps()
	deps.base = nil // build the transport from the environment, as the service does
	rt, err := newEnrolledRuntime(f.getenv, platform.Config{}, quietLog(), deps)
	if err != nil {
		t.Fatalf("an enrolled run stopped on MEISCOPE_CA_BUNDLE: %v", err)
	}
	f.core.SetScopes(corePayload(t, "scope-a", 1, clk.Now()))
	if err := rt.scopes.Refresh(context.Background()); err != nil || len(rt.scopes.Signed()) != 1 {
		t.Fatalf("scopes not fetched with the pinned bundle: %v", err)
	}
	f.mTLSOnly(t, submit.ScopesPath)
}

// messages are the messages of the log lines at level.
func (l *logBuffer) messages(t *testing.T, level string) []string {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(l.b.String()), "\n") {
		if line == "" {
			continue
		}
		var rec struct {
			Level string `json:"level"`
			Msg   string `json:"msg"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if rec.Level == level {
			out = append(out, rec.Msg)
		}
	}
	return out
}

// emittingRuns replaces the runner: every run reports one observation and
// its start, then holds until it is cancelled or finish is closed.
type emittingRuns struct {
	*fakeRuns
	finish chan struct{}
}

func (e *emittingRuns) run(ctx context.Context, sc *scope.Scope, emit func(submit.Observation)) (runner.Report, error) {
	emit(submit.Observation{
		Target:     submit.Target{Kind: submit.KindFile, Host: "app01.example.test", Path: "/opt/app/k.jks"},
		Method:     submit.MethodAdapter,
		ObservedAt: time.Date(2026, 10, 24, 0, 0, 0, 0, time.UTC),
		Outcome:    submit.OutcomeReached,
		Adapter:    &submit.AdapterEvidence{Source: "osquery", File: &submit.FileDigest{SHA256: strings.Repeat("0a", 32)}},
	})
	e.started <- sc.ID
	select {
	case <-ctx.Done():
		e.cancelled <- sc.ID
		return runner.Report{}, ctx.Err()
	case <-e.finish:
		return runner.Report{}, nil
	}
}

// refuse has the core answer 401 to two scope fetches a refresh interval
// apart: the refusal is confirmed.
func (f *refusedFixture) refuse(t *testing.T) {
	t.Helper()
	f.core.Fail(submit.ScopesPath, http.StatusUnauthorized)
	if f.fetch() {
		t.Fatal("the fetch should have been refused")
	}
	f.clk.Advance(f.rt.refresh)
	if f.fetch() || f.rt.status().Certificate.State != "refused" {
		t.Fatalf("the refusal was not confirmed: %+v", f.rt.status().Certificate)
	}
}

// restore has the core accept the collector again.
func (f *refusedFixture) restore(t *testing.T) {
	t.Helper()
	f.core.Fail(submit.ScopesPath, 0)
	f.clk.Advance(f.rt.refresh)
	if !f.fetch() || f.rt.isRefused() {
		t.Fatalf("not restored: %+v", f.rt.status().Certificate)
	}
}

// TestEnrolledRefusedSendsNothing: the run that is cancelled when the refusal
// is confirmed used to POST what it had seen (P40-2). A refused collector
// sends no observation; its renewal attempts go on, quietly and with the
// usual back-off; after recovery observations are sent again.
func TestEnrolledRefusedSendsNothing(t *testing.T) {
	f := newRefusedFixture(t)
	rt, ctx := f.rt, context.Background()
	runs := &emittingRuns{fakeRuns: f.runs, finish: make(chan struct{})}
	rt.sched.runFn = runs.run
	rt.sched.tick(ctx)
	expect(t, runs.started, "scope-a")

	f.refuse(t)
	rt.sched.tick(ctx)
	expect(t, runs.cancelled, "scope-a")
	settle(t, rt.sched)
	if n := f.core.Requests(submit.ObservationsPath); n != 0 {
		t.Fatalf("%d POSTs to %s by a refused collector, want none", n, submit.ObservationsPath)
	}
	if n := f.log.count(t, "WARN", discardedMessage); n != 1 {
		t.Fatalf("the discarded observations were logged %d times, want once", n)
	}

	// Renewal is still attempted from renew_at on (a restored collector near
	// its expiry must renew): a refused attempt is a warning, never an error,
	// and the waits are the renewer's usual back-off.
	f.core.Fail(enrol.CertificatePath, http.StatusUnauthorized)
	f.clk.Advance(rt.store.RenewAt().Sub(f.clk.Now()))
	base := enrol.RenewBackoff.Base
	for i, want := range []time.Duration{base, 2 * base, 4 * base} {
		wait, err := rt.renewer.Step(ctx)
		if err != nil || wait < want/2 || wait > want {
			t.Fatalf("renewal attempt %d while refused: wait %s (want %s to %s), error %v", i+1, wait, want/2, want, err)
		}
		f.clk.Advance(wait)
	}
	if n := f.core.Requests(enrol.CertificatePath); n != 3 {
		t.Fatalf("%d renewal requests while refused, want 3", n)
	}
	if n := f.log.count(t, "WARN", "collector certificate renewal failed; retrying"); n != 3 {
		t.Fatalf("%d renewal warnings, want 3", n)
	}
	for _, msg := range f.log.messages(t, "ERROR") {
		if strings.Contains(msg, "renew") {
			t.Fatalf("a renewal attempt while refused was logged as an error: %s", msg)
		}
	}
	if n := f.core.Requests(submit.ObservationsPath); n != 0 {
		t.Fatalf("%d POSTs to %s by a refused collector, want none", n, submit.ObservationsPath)
	}

	// Restored: the scope runs again and its results are sent.
	f.restore(t)
	tickUntil(ctx, t, rt.sched, runs.started, "scope-a")
	close(runs.finish)
	settle(t, rt.sched)
	if n := len(f.core.Submit.Batches()); n != 1 || len(f.core.Submit.Errors()) != 0 {
		t.Fatalf("%d batches after recovery, want 1 (errors %v)", n, f.core.Submit.Errors())
	}
}

// TestEnrolledRefusedStopsTheCTPollInProgress: a CT poll that is under way
// when the refusal is confirmed submits nothing and keeps no progress; the
// first poll after recovery finds and sends the same certificates.
func TestEnrolledRefusedStopsTheCTPollInProgress(t *testing.T) {
	issuances, err := os.ReadFile(fixtures + "certspotter/issuances-owned.example.json")
	if err != nil {
		t.Fatal(err)
	}
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	f := &refusedFixture{enrolledFixture: newEnrolledFixture(t, clk, 0), clk: clk, log: &logBuffer{}}
	asked, release := make(chan struct{}, 16), make(chan struct{})
	ctService := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		if r.URL.Query().Get("after") != "" {
			_, _ = w.Write([]byte("[]"))
			return
		}
		_, _ = w.Write(issuances)
	}))
	t.Cleanup(ctService.Close)
	f.env[envCTInterval] = "1h"
	f.env["MEISCOPE_CT_CERTSPOTTER_URL"] = ctService.URL
	f.env["MEISCOPE_CT_CRTSH_FALLBACK"] = "false"
	f.core.Submit.SetDomains("owned.example")
	rt, err := newEnrolledRuntime(f.getenv, platform.Config{}, slog.New(slog.NewJSONHandler(f.log, nil)), f.deps())
	if err != nil {
		t.Fatal(err)
	}
	rt.loadMode(context.Background()) // as run does when it has the lock
	f.rt = rt
	if !f.fetch() {
		t.Fatal("the first fetch failed")
	}

	polled := make(chan error, 1)
	go func() { polled <- rt.pollCT(context.Background()) }()
	select {
	case <-asked:
	case <-time.After(10 * time.Second):
		t.Fatal("the CT service was not asked")
	}
	f.refuse(t)
	close(release) // without the cancellation the poll would now go on and submit
	select {
	case err := <-polled:
		if err != nil {
			t.Fatalf("the cancelled poll reported %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the CT poll did not stop")
	}
	if n := f.core.Requests(submit.ObservationsPath); n != 0 {
		t.Fatalf("%d POSTs to %s by a refused collector, want none", n, submit.ObservationsPath)
	}
	if _, err := os.Stat(filepath.Join(f.dir, ctStateFile)); !os.IsNotExist(err) {
		t.Fatalf("CT progress was kept for a poll that sent nothing: %v", err)
	}
	if st := rt.status().CT; st.LastError != "" || !st.LastPoll.IsZero() {
		t.Fatalf("CT status %+v: the cancelled poll is not a poll", st)
	}

	f.restore(t)
	if err := rt.pollCT(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(f.core.Submit.Batches()); n != 1 || len(f.core.Submit.Errors()) != 0 {
		t.Fatalf("%d batches after recovery, want 1 (errors %v)", n, f.core.Submit.Errors())
	}
}

// TestEnrolledRefusedLogsOneErrorAndStatusSaysRefused: while refused, every
// scope fetch used to log the error "scopes not fetched; keeping the last
// good set" (a set that had been dropped), and probing.state said "active"
// (P40-6). The refusal is one error; the fetches that fail after it are
// quiet; /status says refused for probing too.
func TestEnrolledRefusedLogsOneErrorAndStatusSaysRefused(t *testing.T) {
	const notFetched = "scopes not fetched; keeping the last good set"
	f := newRefusedFixture(t)
	rt := f.rt
	if st := rt.status().Probing.State; st != "active" {
		t.Fatalf("probing.state %q before the refusal", st)
	}
	f.refuse(t)
	// The first 401 is an ordinary failed fetch (the set is kept); the one
	// that confirms the refusal logs the refusal only.
	if n := f.log.count(t, "ERROR", notFetched); n != 1 {
		t.Fatalf("%q logged %d times up to the refusal, want once (the first 401)", notFetched, n)
	}
	for range 5 {
		f.clk.Advance(rt.refresh)
		if f.fetch() {
			t.Fatal("the fetch should have been refused")
		}
	}
	if got := f.log.messages(t, "ERROR"); len(got) != 2 || f.log.count(t, "ERROR", refusedMessage) != 1 || f.log.count(t, "ERROR", notFetched) != 1 {
		t.Fatalf("errors logged by a refused collector: %q, want the first failed fetch and the refusal", got)
	}
	if got := f.log.messages(t, "WARN"); len(got) != 0 {
		t.Fatalf("warnings logged by a refused collector: %q", got)
	}

	rec := httptest.NewRecorder()
	rt.handler(platform.HealthHandler()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status", http.NoBody))
	if !strings.Contains(strings.Join(strings.Fields(rec.Body.String()), ""), `"probing":{"state":"refused",`) {
		t.Fatalf("/status of a refused collector: %s", rec.Body.String())
	}
	// An operator's pause is still shown as such.
	rt.sched.run.Pause()
	if st := rt.status().Probing.State; st != "paused" {
		t.Fatalf("probing.state %q for a paused, refused collector", st)
	}
	rt.sched.run.Resume()

	f.restore(t)
	if st := rt.status().Probing.State; st != "active" {
		t.Fatalf("probing.state %q after recovery", st)
	}
	// After recovery a failed fetch is an error again.
	f.core.FailNext(submit.ScopesPath, http.StatusForbidden)
	if f.fetch() {
		t.Fatal("the fetch should have failed")
	}
	if n := f.log.count(t, "ERROR", notFetched); n != 2 {
		t.Fatalf("%q logged %d times, want 2: a failed fetch after recovery is an error again", notFetched, n)
	}
}

// TestEnrolledTransportErrorsNeverShowCoreURLCredentials: an identity saved
// by an older version may hold a core URL with a user name, a password and a
// query string. When the core cannot be reached, Go's error text holds the
// request URL; neither the log nor GET /status shows those parts (P40-3).
func TestEnrolledTransportErrorsNeverShowCoreURLCredentials(t *testing.T) {
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	meta := filepath.Join(f.dir, "identity.json")
	b, err := os.ReadFile(filepath.Clean(meta))
	if err != nil {
		t.Fatal(err)
	}
	withCreds := strings.Replace(f.core.URL, "https://", "https://operator:s3cret-value@", 1) + "/?key=s3cret-value"
	changed := bytes.Replace(b, []byte(`"`+f.core.URL+`"`), []byte(`"`+withCreds+`"`), 1)
	if bytes.Equal(changed, b) {
		t.Fatalf("the core URL is not in identity.json: %s", b)
	}
	if err := os.WriteFile(meta, changed, 0o600); err != nil { // #nosec G703 -- a test temp file
		t.Fatal(err)
	}
	f.env[envCTInterval] = "1h"
	deps := f.deps()
	deps.base = &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("the test network is down")
	}}
	log := &logBuffer{}
	rt, err := newEnrolledRuntime(f.getenv, platform.Config{}, slog.New(slog.NewJSONHandler(log, nil)), deps)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rt.loadMode(ctx) // as run does when it has the lock
	// Every call an enrolled run makes to the core: scopes, renewal, CT.
	if err := rt.scopes.Refresh(ctx); err == nil {
		t.Fatal("the scope fetch reached a core that is down")
	}
	clk.Advance(rt.store.RenewAt().Sub(clk.Now()))
	if _, err := rt.renewer.Step(ctx); err != nil {
		t.Fatal(err)
	}
	// One round of the CT loop, which logs the failed poll.
	loopCtx, stop := context.WithCancel(ctx)
	defer stop()
	polls := 0
	ctLoop(loopCtx, clk, time.Hour, func(c context.Context) error {
		if polls++; polls > 1 {
			stop()
			return c.Err()
		}
		return rt.pollCT(c)
	}, rt.log)

	st := rt.status()
	redacted := strings.Replace(f.core.URL, "https://", "https://REDACTED@", 1) + "/collector/v1/"
	for name, got := range map[string]string{
		"scopes.last_error":              st.Scopes.LastError,
		"certificate.renewal.last_error": st.Certificate.Renewal.LastError,
		"ct.last_error":                  st.CT.LastError,
	} {
		if !strings.Contains(got, redacted) || !strings.Contains(got, "the test network is down") {
			t.Errorf("%s %q: want the transport error with the URL as %s…", name, got, redacted)
		}
	}
	rec := httptest.NewRecorder()
	rt.handler(platform.HealthHandler()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status", http.NoBody))
	log.mu.Lock()
	logged := log.b.String()
	log.mu.Unlock()
	for _, msg := range []string{"scopes not fetched; keeping the last good set", "collector certificate renewal failed; retrying", "CT poll failed; retrying next cycle"} {
		if !strings.Contains(logged, `"msg":"`+msg+`"`) {
			t.Errorf("the log has no %q line:\n%s", msg, logged)
		}
	}
	for name, out := range map[string]string{"log": logged, "/status": rec.Body.String()} {
		if strings.Contains(out, "s3cret-value") || strings.Contains(out, "operator") || strings.Contains(out, "key=") {
			t.Errorf("%s shows the credentials or the query of the core URL:\n%s", name, out)
		}
	}
}

// TestEnrolledRefusalCountsEveryCallToTheCore: a 401 to a submission or to
// a renewal counts toward the refusal as one to a scope fetch does, with the
// same rule: one 401 changes nothing, a second for the same certificate a
// refresh interval later confirms it.
func TestEnrolledRefusalCountsEveryCallToTheCore(t *testing.T) {
	obs := []submit.Observation{{
		Target:     submit.Target{Kind: submit.KindFile, Host: "app01.example.test", Path: "/opt/app/k.jks"},
		Method:     submit.MethodAdapter,
		ObservedAt: time.Date(2026, 10, 24, 0, 0, 0, 0, time.UTC),
		Outcome:    submit.OutcomeReached,
		Adapter:    &submit.AdapterEvidence{Source: "osquery", File: &submit.FileDigest{SHA256: strings.Repeat("0a", 32)}},
	}}
	// Each returns an error when the core refused the call.
	submission := func(f *refusedFixture) error { return f.rt.sched.submit(context.Background(), obs) }
	renewal := func(f *refusedFixture) error {
		f.clk.Advance(max(0, f.rt.store.RenewAt().Sub(f.clk.Now())))
		_, err := f.rt.renewer.Step(context.Background())
		if err != nil {
			return err
		}
		if f.rt.renewer.Status().Failures == 0 {
			return nil // renewed
		}
		return errors.New("renewal refused")
	}
	scopeFetch := func(f *refusedFixture) error {
		if f.fetch() {
			return nil
		}
		return errors.New("scope fetch refused")
	}
	for _, c := range []struct {
		name          string
		first, second func(*refusedFixture) error
		between       string // the certificate state after the first refusal
	}{
		{"submission twice", submission, submission, "valid"},
		{"renewal twice", renewal, renewal, "renewal_failing"},
		{"scope fetch, then renewal", scopeFetch, renewal, "valid"},
		{"submission, then scope fetch", submission, scopeFetch, "valid"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newRefusedFixture(t)
			for _, p := range []string{submit.ObservationsPath, submit.ScopesPath, enrol.CertificatePath} {
				f.core.Fail(p, http.StatusUnauthorized)
			}
			if err := c.first(f); err == nil {
				t.Fatal("the first call should have been refused")
			}
			f.wantNormal(t, c.between)
			f.clk.Advance(f.rt.refresh)
			if err := c.second(f); err == nil {
				t.Fatal("the second call should have been refused")
			}
			if st := f.rt.status(); st.Certificate.State != "refused" || st.Scopes.Count != 0 {
				t.Fatalf("certificate %+v, scopes %d: a second 401 a refresh interval after the first must be confirmed", st.Certificate, st.Scopes.Count)
			}
			if n := f.log.count(t, "ERROR", refusedMessage); n != 1 {
				t.Fatalf("the refusal was logged %d times, want once", n)
			}
			// While refused nothing is submitted.
			before := f.core.Requests(submit.ObservationsPath)
			if err := submission(f); err != nil || f.core.Requests(submit.ObservationsPath) != before {
				t.Fatalf("submitted while refused: %v", err)
			}
		})
	}
}

// TestEnrolledSubmissionAcceptedForgetsARefusal: a submission the core
// accepts forgets an earlier 401, as a scope fetch that succeeds does.
func TestEnrolledSubmissionAcceptedForgetsARefusal(t *testing.T) {
	f := newRefusedFixture(t)
	f.core.Fail(submit.ScopesPath, http.StatusUnauthorized)
	if f.fetch() {
		t.Fatal("the fetch should have been refused")
	}
	f.clk.Advance(f.rt.refresh)
	f.core.Submit.SetDomains("owned.example")
	if err := f.rt.pollCT(context.Background()); err != nil { // owned domains: 200
		t.Fatal(err)
	}
	f.clk.Advance(f.rt.refresh)
	if f.fetch() {
		t.Fatal("the fetch should have been refused")
	}
	f.wantNormal(t, "valid")
}

// TestEnrolledRefusalOfAReplacedCertificateIsIgnored: the renewal race. The
// answers to requests sent with a certificate that has been replaced since
// are 401 once the core has seen the new one; however many arrive, and
// however far apart, they never stop a collector whose current certificate
// is accepted.
func TestEnrolledRefusalOfAReplacedCertificateIsIgnored(t *testing.T) {
	f := newRefusedFixture(t)
	rt, ctx := f.rt, context.Background()
	old := rt.store.Generation()
	f.clk.Advance(rt.store.RenewAt().Sub(f.clk.Now()))
	if _, err := rt.renewer.Step(ctx); err != nil || rt.store.Generation() == old {
		t.Fatalf("not renewed: %v", err)
	}
	for range 3 {
		rt.noteCoreAnswer(ctx, old, http.StatusUnauthorized)
		f.clk.Advance(rt.refresh)
	}
	f.wantNormal(t, "valid")
	// A 401 for the current certificate still counts.
	rt.noteCoreAnswer(ctx, rt.store.Generation(), http.StatusUnauthorized)
	f.clk.Advance(rt.refresh)
	rt.noteCoreAnswer(ctx, rt.store.Generation(), http.StatusUnauthorized)
	if st := rt.status().Certificate; st.State != "refused" {
		t.Fatalf("certificate %+v, want refused", st)
	}
}

// renewingTransport renews the certificate while the request is out and
// then answers 401, as the core does for a certificate it has superseded.
type renewingTransport struct {
	t *testing.T
	f *refusedFixture
	n int
}

func (r *renewingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r.n++
	old := r.f.rt.store.Generation()
	r.f.clk.Advance(r.f.rt.store.RenewAt().Sub(r.f.clk.Now()))
	if _, err := r.f.rt.renewer.Step(req.Context()); err != nil || r.f.rt.store.Generation() == old {
		r.t.Errorf("not renewed: %v", err)
	}
	return &http.Response{StatusCode: http.StatusUnauthorized, Body: http.NoBody, Request: req}, nil
}

// TestEnrolledRefusalOfARequestOutDuringARenewalIsIgnored: the renewal
// race through the round tripper itself. A request
// that left with the old certificate and is refused after the switch to the
// new one is no strike against the new one: answerWatch must read the
// generation before the call.
func TestEnrolledRefusalOfARequestOutDuringARenewalIsIgnored(t *testing.T) {
	f := newRefusedFixture(t)
	rt := f.rt
	next := &renewingTransport{t: t, f: f}
	w := &answerWatch{next: next, gen: rt.store.Generation, note: rt.noteCoreAnswer}
	req := httptest.NewRequest(http.MethodGet, f.core.URL+submit.ScopesPath, nil)
	resp, err := w.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if next.n != 1 {
		t.Fatalf("%d calls, want 1", next.n)
	}
	rt.mu.Lock()
	since := rt.refusedAt
	rt.mu.Unlock()
	if !since.IsZero() {
		t.Fatalf("a 401 for the replaced certificate was recorded as a strike at %v", since)
	}
	// So one 401 for the current certificate a refresh later is only a first strike.
	f.clk.Advance(rt.refresh)
	rt.noteCoreAnswer(context.Background(), rt.store.Generation(), http.StatusUnauthorized)
	f.wantNormal(t, "valid")
}

// TestEnrolledStatusReadsTheRefusalInOnePiece: GET /status is answered while
// the calls to the core go on. It must never show "refused" without
// refused_since, or refused_since in another state, whatever answer of the
// core lands meanwhile. Under -race it also holds
// the lock around that read.
func TestEnrolledStatusReadsTheRefusalInOnePiece(t *testing.T) {
	f := newRefusedFixture(t)
	rt, ctx := f.rt, context.Background()
	rt.refresh = time.Second // so that the fake clock stays far from the certificate's end
	gen := rt.store.Generation()
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() { // the core refuses the collector, confirms it, accepts it again
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
			}
			rt.noteCoreAnswer(ctx, gen, http.StatusUnauthorized)
			f.clk.Advance(rt.refresh)
			rt.noteCoreAnswer(ctx, gen, http.StatusUnauthorized)
			rt.noteCoreAnswer(ctx, gen, http.StatusOK)
		}
	}()
	defer func() { close(stop); <-stopped }()
	seen := map[string]int{}
	deadline := time.Now().Add(20 * time.Second)
	for n := 0; n < 20000 || seen["refused"] < 100 || seen["valid"] < 100; n++ {
		if time.Now().After(deadline) {
			t.Fatalf("states seen %v after %d answers: the test needs both", seen, n)
		}
		c := rt.status().Certificate
		seen[c.State]++
		if (c.State == "refused") == c.RefusedSince.IsZero() {
			t.Fatalf("answer %d: state %q with refused_since %v", n, c.State, c.RefusedSince)
		}
	}
	if len(seen) != 2 {
		t.Fatalf("states seen %v, want refused and valid only", seen)
	}
}
