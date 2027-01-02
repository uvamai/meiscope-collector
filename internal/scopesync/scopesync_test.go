package scopesync

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/scope"
)

var t0 = time.Date(2026, 11, 11, 9, 0, 0, 0, time.UTC)

type fixture struct {
	priv  ed25519.PrivateKey
	keys  []identity.ScopeSigningKey
	clk   *clock.Fake
	list  []scope.Signed
	err   error
	calls int
	set   *Set
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{
		priv: priv, clk: clock.NewFake(t0),
		keys: []identity.ScopeSigningKey{{KeyID: "k1", PublicKey: base64.StdEncoding.EncodeToString(pub)}},
	}
	tr, err := scope.LoadTracker(filepath.Join(t.TempDir(), "versions.json"))
	if err != nil {
		t.Fatal(err)
	}
	fetch := func(context.Context) ([]scope.Signed, error) {
		f.calls++
		return f.list, f.err
	}
	f.set = New(fetch, func() (scope.Keyring, error) { return KeyringFrom(f.keys) }, tr, f.clk, nil)
	return f
}

func payload(t *testing.T, id string, version int64, notAfter time.Time) []byte {
	t.Helper()
	sc := scope.Scope{
		ID: id, TenantID: "tenant-1", Version: version,
		Targets:       []scope.Target{{Host: "192.0.2.10", Port: 443, Protocol: scope.ProtocolTLS}},
		Policy:        scope.ScanPolicy{RatePer24: 1, Burst: 1, DryRun: true},
		Authorisation: scope.Authorisation{By: "owner@example.test", At: t0.Add(-time.Hour), Document: "TEST-1"},
		NotBefore:     t0.Add(-time.Minute), NotAfter: notAfter,
	}
	b, err := json.Marshal(sc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (f *fixture) sign(p []byte) scope.Signed {
	return scope.Signed{Payload: p, Signature: ed25519.Sign(f.priv, p), KeyID: "k1"}
}

func ids(s *Set) []string {
	var out []string
	for _, sc := range s.Scopes() {
		out = append(out, sc.ID)
	}
	return out
}

func TestRefreshVerifiesAndTracksVersions(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.list = []scope.Signed{f.sign(payload(t, "a", 1, t0.Add(time.Hour))), f.sign(payload(t, "b", 1, t0.Add(time.Hour)))}
	if err := f.set.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if got := ids(f.set); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("held %v", got)
	}
	if n := len(f.set.Signed()); n != 2 {
		t.Fatalf("signed %d", n)
	}

	// The core lists a newer version of a and no longer lists b.
	f.list = []scope.Signed{f.sign(payload(t, "a", 2, t0.Add(time.Hour)))}
	if err := f.set.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if sc := f.set.Scopes(); len(sc) != 1 || sc[0].ID != "a" || sc[0].Version != 2 {
		t.Fatalf("held %+v", sc)
	}

	// A version rollback is refused, and a is no longer held.
	f.list = []scope.Signed{f.sign(payload(t, "a", 1, t0.Add(time.Hour)))}
	if err := f.set.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if st := f.set.Status(); st.Count != 0 || st.Refused != 1 {
		t.Fatalf("status %+v", st)
	}
	if err := f.set.FirstRefused(); !errors.Is(err, scope.ErrReplayed) {
		t.Fatalf("first refusal %v, want the rollback", err)
	}
	// Version 2 is still accepted again afterwards.
	f.list = []scope.Signed{f.sign(payload(t, "a", 2, t0.Add(time.Hour)))}
	if err := f.set.Refresh(ctx); err != nil || len(f.set.Scopes()) != 1 {
		t.Fatalf("%v %v", ids(f.set), err)
	}
	if err := f.set.FirstRefused(); err != nil {
		t.Fatalf("a fetch that refused nothing keeps an old refusal: %v", err)
	}
}

func TestRefreshRefusesTamperedAndUnknownKeys(t *testing.T) {
	f := newFixture(t)
	tampered := f.sign(payload(t, "a", 1, t0.Add(time.Hour)))
	tampered.Payload = []byte(string(tampered.Payload[:len(tampered.Payload)-1]) + ` ,"x":1}`)
	unknown := f.sign(payload(t, "b", 1, t0.Add(time.Hour)))
	unknown.KeyID = "k9"
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	foreign := scope.Signed{Payload: payload(t, "c", 1, t0.Add(time.Hour)), KeyID: "k1"}
	foreign.Signature = ed25519.Sign(other, foreign.Payload)
	good := f.sign(payload(t, "d", 1, t0.Add(time.Hour)))
	dup := f.sign(payload(t, "d", 2, t0.Add(time.Hour)))
	f.list = []scope.Signed{tampered, unknown, foreign, good, dup}
	if err := f.set.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := f.set.Status(); st.Count != 1 || st.IDs[0] != "d" || st.Refused != 4 {
		t.Fatalf("status %+v", st)
	}
	if err := f.set.FirstRefused(); !errors.Is(err, scope.ErrBadSignature) {
		t.Fatalf("first refusal %v, want the tampered entry's", err)
	}
	if sc := f.set.Scopes(); sc[0].Version != 1 {
		t.Fatalf("the duplicate replaced the first entry: %+v", sc[0])
	}
}

func TestFailedFetchKeepsLastGoodSetAndExpiryDrops(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.list = []scope.Signed{f.sign(payload(t, "short", 1, t0.Add(10*time.Minute))), f.sign(payload(t, "long", 1, t0.Add(time.Hour)))}
	if err := f.set.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	f.err = errors.New("HTTP 503")
	if err := f.set.Refresh(ctx); err == nil {
		t.Fatal("a failed fetch must return its error")
	}
	st := f.set.Status()
	if st.Count != 2 || st.LastError == "" || !st.LastFetch.Equal(t0) {
		t.Fatalf("status %+v", st)
	}
	// Back-off after failures, capped at the interval.
	if w := f.set.Wait(5 * time.Minute); w != 30*time.Second {
		t.Fatalf("wait %v", w)
	}
	for range 5 {
		_ = f.set.Refresh(ctx)
	}
	if w := f.set.Wait(5 * time.Minute); w != 5*time.Minute {
		t.Fatalf("wait %v", w)
	}
	// An expired scope drops out of the kept set.
	f.clk.Advance(15 * time.Minute)
	if got := ids(f.set); len(got) != 1 || got[0] != "long" {
		t.Fatalf("held %v", got)
	}
	// A good fetch clears the error and the back-off.
	f.err = nil
	f.clk.Advance(time.Minute)
	if err := f.set.Refresh(ctx); err != nil || f.set.Status().LastError != "" || f.set.Wait(time.Minute) != time.Minute {
		t.Fatalf("%v %+v", err, f.set.Status())
	}
	// "short" is now expired at verification and refused.
	if got := ids(f.set); len(got) != 1 || got[0] != "long" {
		t.Fatalf("held %v", got)
	}
}

func TestStopEmptiesTheSetAndEndsRun(t *testing.T) {
	f := newFixture(t)
	f.list = []scope.Signed{f.sign(payload(t, "a", 1, t0.Add(time.Hour)))}
	if err := f.set.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.set.Stop("certificate expired")
	if len(f.set.Signed()) != 0 || f.set.Status().Stopped == "" {
		t.Fatal("a stopped set must be empty")
	}
	calls := f.calls
	f.set.Run(context.Background(), time.Minute) // returns at once
	if err := f.set.Refresh(context.Background()); err == nil || f.calls != calls {
		t.Fatal("a stopped set must not fetch")
	}
}

func TestKeyringFromRefusesBadKeys(t *testing.T) {
	if _, err := KeyringFrom(nil); err == nil {
		t.Fatal("no keys must be refused")
	}
	if _, err := KeyringFrom([]identity.ScopeSigningKey{{KeyID: "k", PublicKey: "!!"}}); err == nil {
		t.Fatal("bad base64 must be refused")
	}
}

// levels returns the level of each "scopes not fetched" line in buf, in order.
func levels(t *testing.T, buf *bytes.Buffer) []string {
	t.Helper()
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var rec struct{ Level, Msg string }
		if line == "" {
			continue
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if rec.Msg == "scopes not fetched; keeping the last good set" {
			out = append(out, rec.Level)
		}
	}
	buf.Reset()
	return out
}

// TestDropEmptiesTheSetUntilAFetchSucceeds: Drop empties the set without
// stopping it. While dropped, the failure that the caller dropped it for is
// not logged again (debug), but a fetch that fails for another reason is a
// warning once, so a network fault that starts while the core refuses the
// collector is seen. The first fetch that succeeds brings the scopes back,
// and failures after it are errors again.
func TestDropEmptiesTheSetUntilAFetchSucceeds(t *testing.T) {
	f := newFixture(t)
	var buf bytes.Buffer
	f.set.log = slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx := context.Background()
	f.list = []scope.Signed{f.sign(payload(t, "a", 1, t0.Add(time.Hour)))}
	if err := f.set.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	refused, down := errors.New("HTTP 401"), errors.New("connection refused")

	f.err = refused
	_ = f.set.Refresh(ctx)
	if got := levels(t, &buf); len(got) != 1 || got[0] != "ERROR" {
		t.Fatalf("before Drop: %v, want one ERROR", got)
	}
	f.set.Drop(ctx, "test")
	if got := ids(f.set); len(got) != 0 || f.set.Stopped() != "" {
		t.Fatalf("after Drop: scopes %v, stopped %q; want none and not stopped", got, f.set.Stopped())
	}
	for _, e := range []error{refused, refused, down, down, down, refused, refused} {
		f.err = e
		_ = f.set.Refresh(ctx)
	}
	if got := strings.Join(levels(t, &buf), " "); got != "DEBUG DEBUG WARN DEBUG DEBUG WARN DEBUG" {
		t.Fatalf("while dropped: %s, want DEBUG DEBUG WARN DEBUG DEBUG WARN DEBUG", got)
	}
	if got := ids(f.set); len(got) != 0 {
		t.Fatalf("a failed fetch brought back %v", got)
	}

	f.err = nil
	if err := f.set.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if got := ids(f.set); len(got) != 1 {
		t.Fatalf("after a good fetch: %v, want a", got)
	}
	f.err = down
	_ = f.set.Refresh(ctx)
	if got := levels(t, &buf); len(got) != 1 || got[0] != "ERROR" {
		t.Fatalf("after recovery: %v, want one ERROR", got)
	}
}

// TestDroppedWarnsOncePerKindOfFailure: while dropped, failures that differ
// only in what changes on every attempt (here the local port of the
// connection) are one kind of failure: one warning.
func TestDroppedWarnsOncePerKindOfFailure(t *testing.T) {
	f := newFixture(t)
	var buf bytes.Buffer
	f.set.log = slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx := context.Background()
	f.set.Drop(ctx, "test")
	reset := func(port int) error {
		op := &net.OpError{
			Op: "read", Net: "tcp",
			Source: &net.TCPAddr{IP: net.IPv4(10, 0, 0, 5), Port: port},
			Addr:   &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 8443},
			Err:    &os.SyscallError{Syscall: "read", Err: syscall.ECONNRESET},
		}
		return fmt.Errorf("fetch scopes: %w", &url.Error{Op: "Get", URL: "https://core.example/collector/v1/scopes", Err: op})
	}
	for _, e := range []error{reset(54321), reset(54322), reset(54323), errors.New("HTTP 401"), reset(54324)} {
		f.err = e
		_ = f.set.Refresh(ctx)
	}
	if got := strings.Join(levels(t, &buf), " "); got != "WARN DEBUG DEBUG WARN WARN" {
		t.Fatalf("while dropped: %s, want WARN DEBUG DEBUG WARN WARN", got)
	}
}

// TestDroppedWarnsOncePerKindOfNameLookupFailure: a lookup that times out
// names the local port of its own query in its text; it is one kind of
// failure all the same. Another outcome of the lookup is another kind.
func TestDroppedWarnsOncePerKindOfNameLookupFailure(t *testing.T) {
	f := newFixture(t)
	var buf bytes.Buffer
	f.set.log = slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx := context.Background()
	f.set.Drop(ctx, "test")
	lookup := func(e *net.DNSError) error {
		e.Name, e.Server = "core.example", "192.0.2.53:53"
		return fmt.Errorf("scopes: %w", &url.Error{Op: "Get", URL: "https://core.example/collector/v1/scopes", Err: &net.OpError{Op: "dial", Net: "tcp", Err: e}})
	}
	timeout := func(port int) error {
		return lookup(&net.DNSError{Err: fmt.Sprintf("read udp 10.0.0.5:%d->192.0.2.53:53: i/o timeout", port), IsTimeout: true, IsTemporary: true})
	}
	refused := func(port int) error {
		return lookup(&net.DNSError{Err: fmt.Sprintf("read udp 10.0.0.5:%d->192.0.2.53:53: read: connection refused", port), IsTemporary: true})
	}
	notFound := lookup(&net.DNSError{Err: "no such host", IsNotFound: true})
	for _, e := range []error{timeout(54321), timeout(54322), timeout(54323), notFound, notFound, refused(54324), refused(54325), timeout(54326)} {
		f.err = e
		_ = f.set.Refresh(ctx)
	}
	if got, want := strings.Join(levels(t, &buf), " "), "WARN DEBUG DEBUG WARN DEBUG WARN DEBUG WARN"; got != want {
		t.Fatalf("while dropped: %s, want %s", got, want)
	}
}

// TestDroppedTellsARefusedProxyFromARefusedCore: both end in "connection
// refused"; the errors are the ones net/http really returns for a loopback
// port nobody listens on.
func TestDroppedTellsARefusedProxyFromARefusedCore(t *testing.T) {
	f := newFixture(t)
	var buf bytes.Buffer
	f.set.log = slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx := context.Background()
	f.set.Drop(ctx, "test")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	fetch := func(proxy func(*http.Request) (*url.URL, error)) error {
		hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: proxy, DisableKeepAlives: true}}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+closed+"/collector/v1/scopes", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := hc.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("somebody listens on the closed port")
		}
		return fmt.Errorf("scopes: %w", err)
	}
	viaProxy := http.ProxyURL(&url.URL{Scheme: "http", Host: closed})
	for _, p := range []func(*http.Request) (*url.URL, error){nil, nil, viaProxy, viaProxy, nil} {
		f.err = fetch(p)
		_ = f.set.Refresh(ctx)
	}
	if got, want := strings.Join(levels(t, &buf), " "), "WARN DEBUG WARN DEBUG WARN"; got != want {
		t.Fatalf("while dropped: %s, want %s", got, want)
	}
}

// TestRefusedScopesLogIsBounded: a long list of refused scopes is counted in
// full, but logs 20 of them and one summary per refresh, with a long key id
// cut.
func TestRefusedScopesLogIsBounded(t *testing.T) {
	for n, lines := range map[int]int{20: 20, 21: 21, 500: 21} {
		f := newFixture(t)
		var logs bytes.Buffer
		f.set.log = slog.New(slog.NewTextHandler(&logs, nil))
		for range n {
			s := f.sign(payload(t, "a", 1, t0.Add(time.Hour)))
			s.KeyID = strings.Repeat("k", 5000)
			f.list = append(f.list, s)
		}
		if err := f.set.Refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := strings.Count(logs.String(), "\n"); got != lines || logs.Len() > 400*lines || f.set.Status().Refused != n {
			t.Errorf("%d refused: %d lines, %d bytes, status %+v", n, got, logs.Len(), f.set.Status())
		}
		if n > 20 && !strings.Contains(logs.String(), fmt.Sprintf("refused=%d", n)) {
			t.Errorf("%d refused: no total", n)
		}
	}
}
