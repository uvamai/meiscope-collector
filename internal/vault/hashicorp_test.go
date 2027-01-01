package vault

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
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

	"github.com/uvamai/meiscope-collector/internal/credential"
)

// Tests of the HashiCorp Vault / OpenBao client against a fake vault over TLS
// (design sections 5 to 8 and 12). Each test says its steps and the expected
// result; the test name is the evidence. The words below are chosen so that a
// test can see whether any of them shows up in an error or a log line.
const (
	testSecretID = "SECRETID-7d1f" //nolint:gosec // a word to search for, not a secret
	testRoleID   = "ROLEID-55aa"
	testToken    = "TOKEN-c0ffee"
	testPath     = "PATHWORD/db pass"
	testField    = "FIELDWORD"
	testValue    = "VALUEWORD-9"
	testNS       = "team-a"
)

// fakeVault answers like a vault with an AppRole and one KV secret.
type fakeVault struct {
	t   *testing.T
	srv *httptest.Server

	mu         sync.Mutex
	logins     int                                               // complete sign-ins received, secret id included
	tokens     int                                               // tokens given
	login      func(w http.ResponseWriter, r *http.Request) bool // true: answered
	read       func(w http.ResponseWriter, r *http.Request) bool
	health     int             // status of sys/health
	healthOf   func(n int) int // status of the n-th health check, when set
	checks     int
	refuseWith int      // the answer to a refused token: 403, or 401
	caps       []string // the answer of sys/capabilities-self; nil: 403
	refused    map[string]bool
	revoked    []string
	seen       []*http.Request
	onLogin    func() // runs when a sign-in arrives, before the answer
	policies   []string
	lease      int
	data       map[string]any // the fields
}

func newFakeVault(t *testing.T) *fakeVault {
	f := &fakeVault{
		t: t, health: 200, refused: map[string]bool{}, lease: 300, refuseWith: http.StatusForbidden,
		data: map[string]any{testField: testValue + "\n"},
	}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeVault) caPEM() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.srv.Certificate().Raw}))
}

func (f *fakeVault) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.seen = append(f.seen, r)
	f.mu.Unlock()
	switch {
	case r.URL.Path == "/v1/sys/health":
		f.mu.Lock()
		c := f.health
		f.checks++
		if f.healthOf != nil {
			c = f.healthOf(f.checks)
		}
		f.mu.Unlock()
		w.WriteHeader(c)
	case strings.HasSuffix(r.URL.Path, "/login"):
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["secret_id"] != testSecretID || body["role_id"] != testRoleID {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.logins++
		on, answer := f.onLogin, f.login
		f.mu.Unlock()
		if on != nil {
			on()
		}
		if answer != nil && answer(w, r) {
			return
		}
		f.mu.Lock()
		f.tokens++
		tok := fmt.Sprintf("%s-%d", testToken, f.tokens)
		policies, lease := f.policies, f.lease
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": tok, "lease_duration": lease, "policies": policies}})
	case r.URL.Path == "/v1/sys/capabilities-self":
		var body struct {
			Paths []string `json:"paths"`
		}
		f.mu.Lock()
		caps := f.caps
		f.mu.Unlock()
		if caps == nil || json.NewDecoder(r.Body).Decode(&body) != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		data := map[string]any{}
		for _, p := range body.Paths {
			data[p] = caps
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	case r.URL.Path == "/v1/auth/token/revoke-self":
		f.mu.Lock()
		f.revoked = append(f.revoked, r.Header.Get("X-Vault-Token"))
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	default:
		f.mu.Lock()
		bad := f.refused[r.Header.Get("X-Vault-Token")] || !strings.HasPrefix(r.Header.Get("X-Vault-Token"), testToken)
		answer, data, code := f.read, f.data, f.refuseWith
		f.mu.Unlock()
		if bad {
			w.WriteHeader(code)
			return
		}
		if answer != nil && answer(w, r) {
			return
		}
		if strings.Contains(r.URL.Path, "/data/") {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": data, "metadata": map[string]any{"version": 7}}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	}
}

func (f *fakeVault) count() (logins int, seen []*http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.logins, append([]*http.Request(nil), f.seen...)
}

type testReader struct {
	*HashiCorpReader
	clock *fakeClock
	dir   string
	notes *[]string
	slept *[]time.Duration
}

func kv2() Entry { return Entry{Mount: "secret", KV: 2, Path: testPath, Field: testField} }

func newTestReader(t *testing.T, f *fakeVault, change func(*Config, *Options)) testReader {
	t.Helper()
	c := &Config{Version: 1, HashiCorp: &HashiCorp{
		Connection: Connection{CAPEM: f.caPEM(), Proxy: ProxyDirect},
		Address:    f.srv.URL, Namespace: testNS, AuthMount: "approle", RoleID: testRoleID,
	}}
	var notes []string
	var nmu sync.Mutex
	o := Options{
		StateDir: t.TempDir(), Service: true,
		Own: func(_ context.Context, ref string) (credential.Secret, error) {
			switch ref {
			case credential.RefVaultSecretID:
				return credential.NewSecret(testSecretID), nil
			case credential.RefSignInMarkKey:
				return credential.NewSecret("a key of the marks, 32 bytes...."), nil
			}
			return credential.Secret{}, credential.ErrNotFound
		},
		Note: func(s string) { nmu.Lock(); notes = append(notes, s); nmu.Unlock() },
	}
	if change != nil {
		change(c, &o)
	}
	r, err := NewHashiCorp(c, o)
	if err != nil {
		t.Fatal(err)
	}
	clock := newClock()
	r.lim.clock = clock
	var slept []time.Duration
	var smu sync.Mutex
	r.sleep = func(ctx context.Context, d time.Duration) error {
		smu.Lock()
		slept = append(slept, d)
		smu.Unlock()
		return ctx.Err()
	}
	t.Cleanup(r.Close)
	return testReader{HashiCorpReader: r, clock: clock, dir: o.StateDir, notes: &notes, slept: &slept}
}

// noSecrets fails if text holds the secret id, a token, the role id, the path,
// the field or the value.
func noSecrets(t *testing.T, what, text string) {
	t.Helper()
	for _, s := range []string{testSecretID, testToken, testRoleID, "PATHWORD", testField, testValue} {
		if strings.Contains(text, s) {
			t.Errorf("%s holds %q: %s", what, s, text)
		}
	}
}

// Steps: read a KV 2 and a KV 1 entry with a namespace and a path with a space.
// Expected: the paths are /v1/secret/data/... and /v1/kv/..., escaped; the
// namespace goes with the sign-in and the read, not with sys/health; the token
// only with the read; the trailing line end is cut; KV 2 gives its version.
func TestReadKVOneAndTwo(t *testing.T) {
	f := newFakeVault(t)
	r := newTestReader(t, f, nil)
	v, version, err := r.read(context.Background(), "db", kv2())
	if err != nil || v.Reveal() != testValue || version != 7 {
		t.Fatalf("kv2: %q %d %v", v.Reveal(), version, err)
	}
	v, _, err = r.read(context.Background(), "db1", Entry{Mount: "kv", KV: 1, Path: "app", Field: testField})
	if err != nil || v.Reveal() != testValue {
		t.Fatalf("kv1: %v", err)
	}
	_, seen := f.count()
	if len(seen) != 3 {
		t.Fatalf("%d requests", len(seen))
	}
	login, read2, read1 := seen[0], seen[1], seen[2]
	if login.URL.Path != "/v1/auth/approle/login" || login.Header.Get("X-Vault-Token") != "" || login.Header.Get("X-Vault-Namespace") != testNS {
		t.Errorf("login: %s %v", login.URL.Path, login.Header)
	}
	if read2.URL.EscapedPath() != "/v1/secret/data/PATHWORD/db%20pass" || read2.Header.Get("X-Vault-Namespace") != testNS || read2.Header.Get("X-Vault-Token") == "" {
		t.Errorf("kv2 read: %s %v", read2.URL.EscapedPath(), read2.Header)
	}
	if read1.URL.Path != "/v1/kv/app" {
		t.Errorf("kv1 read: %s", read1.URL.Path)
	}
	for _, s := range seen {
		if s.ProtoMajor != 1 {
			t.Errorf("%s over %s", s.URL.Path, s.Proto)
		}
	}
}

// Steps: 100 reads at once. Expected: one sign-in.
func TestParallelReadsSignInOnce(t *testing.T) {
	f := newFakeVault(t)
	r := newTestReader(t, f, nil)
	var wg sync.WaitGroup
	var bad atomic.Int32
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := r.Read(context.Background(), "db", kv2()); err != nil {
				bad.Add(1)
			}
		}()
	}
	wg.Wait()
	if n, _ := f.count(); n != 1 || bad.Load() != 0 {
		t.Fatalf("%d sign-ins, %d failed", n, bad.Load())
	}
}

// Steps: a read, then the vault refuses that token (revoked), then a read; then
// the vault refuses every token. Both with 403 and with 401. Expected: the
// reused token's refusal brings one new sign-in and the read works; a fresh
// token's refusal is "refused" without a third sign-in, and the name pauses
// 60 s with the same error and no request.
func TestRefusedToken(t *testing.T) {
	for _, code := range []int{http.StatusForbidden, http.StatusUnauthorized} {
		t.Run(fmt.Sprint(code), func(t *testing.T) { refusedToken(t, code) })
	}
}

func refusedToken(t *testing.T, code int) {
	f := newFakeVault(t)
	f.refuseWith = code
	r := newTestReader(t, f, nil)
	if _, err := r.Read(context.Background(), "db", kv2()); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.refused[testToken+"-1"] = true
	f.mu.Unlock()
	if _, err := r.Read(context.Background(), "db", kv2()); err != nil {
		t.Fatalf("after a revoked token: %v", err)
	}
	if n, _ := f.count(); n != 2 {
		t.Fatalf("%d sign-ins", n)
	}
	f.mu.Lock()
	f.refused[testToken+"-2"], f.refused[testToken+"-3"] = true, true
	f.mu.Unlock()
	_, err := r.Read(context.Background(), "db", kv2())
	if ErrorClass(err) != "refused" {
		t.Fatalf("refused: %v", err)
	}
	n, seen := f.count()
	if n != 3 {
		t.Fatalf("%d sign-ins", n)
	}
	_, err2 := r.Read(context.Background(), "db", kv2())
	if _, seen2 := f.count(); err2 == nil || err2.Error() != err.Error() || len(seen2) != len(seen) {
		t.Fatalf("no pause: %v, %d requests", err2, len(seen2)-len(seen))
	}
	// A token from a sign-in of this read that is refused brings no second
	// sign-in.
	f2 := newFakeVault(t)
	f2.read = func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(code); return true }
	r2 := newTestReader(t, f2, nil)
	if _, err := r2.Read(context.Background(), "db", kv2()); ErrorClass(err) != "refused" {
		t.Fatalf("fresh token refused: %v", err)
	}
	if n, _ := f2.count(); n != 1 {
		t.Fatalf("fresh token refused: %d sign-ins", n)
	}
}

// Steps: the vault answers 404. Expected: not credential.ErrNotFound (that
// means "not configured"), class not-found, and the name pauses.
func TestNotFoundIsNotMissing(t *testing.T) {
	f := newFakeVault(t)
	f.read = func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(404); return true }
	r := newTestReader(t, f, nil)
	_, err := r.Read(context.Background(), "db", kv2())
	if errors.Is(err, credential.ErrNotFound) || ErrorClass(err) != "not-found" {
		t.Fatalf("404: %v", err)
	}
	st, _ := r.Status()
	if st["db"].ErrorClass != "not-found" || st["db"].LastError.IsZero() {
		t.Fatalf("status %+v", st)
	}
}

// Steps: fields that are missing, not text, empty, too large, a private key;
// a KV 2 entry against a KV 1 answer. Expected: each refused with class value
// or answer, and nothing of the value in the error.
func TestValueChecks(t *testing.T) {
	big := strings.Repeat("x", maxValue+1)
	for name, d := range map[string]any{
		"missing":     map[string]any{"other": "x"},
		"not text":    map[string]any{testField: 5},
		"empty":       map[string]any{testField: "\r\n"},
		"too large":   map[string]any{testField: big},
		"private key": map[string]any{testField: "-----BEGIN RSA PRIVATE KEY-----\n" + testValue + "\n-----END RSA PRIVATE KEY-----"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeVault(t)
			f.data = d.(map[string]any)
			r := newTestReader(t, f, nil)
			_, err := r.Read(context.Background(), "db", kv2())
			if c := ErrorClass(err); c != "value" {
				t.Fatalf("class %q: %v", c, err)
			}
			noSecrets(t, "error", err.Error())
		})
	}
	f := newFakeVault(t)
	f.read = func(w http.ResponseWriter, _ *http.Request) bool {
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{testField: testValue}})
		return true
	}
	r := newTestReader(t, f, nil)
	_, err := r.Read(context.Background(), "db", kv2())
	if ErrorClass(err) != "answer" || !strings.Contains(err.Error(), "kv") {
		t.Fatalf("kv mix-up: %v", err)
	}
}

// Steps: 503 twice then the value; 429 with Retry-After 3 then the value; 503
// always. Expected: waits of 1 s and 2 s; a wait of 3 s; after two retries a
// "server" error and a pause of the whole vault.
func TestRetries(t *testing.T) {
	answers := func(codes ...int) func(w http.ResponseWriter, _ *http.Request) bool {
		var mu sync.Mutex
		return func(w http.ResponseWriter, _ *http.Request) bool {
			mu.Lock()
			defer mu.Unlock()
			if len(codes) == 0 {
				return false
			}
			c := codes[0]
			codes = codes[1:]
			if c == 429 {
				w.Header().Set("Retry-After", "3")
			}
			w.WriteHeader(c)
			return true
		}
	}
	f := newFakeVault(t)
	f.read = answers(503, 503)
	r := newTestReader(t, f, nil)
	if _, err := r.Read(context.Background(), "db", kv2()); err != nil || fmt.Sprint(*r.slept) != "[1s 2s]" {
		t.Fatalf("503: %v %v", err, *r.slept)
	}
	f.read = answers(429)
	*r.slept = nil
	if _, err := r.Read(context.Background(), "db2", kv2()); err != nil || fmt.Sprint(*r.slept) != "[3s]" {
		t.Fatalf("429: %v %v", err, *r.slept)
	}
	f.read = answers(503, 503, 503)
	_, err := r.Read(context.Background(), "db3", kv2())
	if ErrorClass(err) != "server" {
		t.Fatalf("503 always: %v", err)
	}
	if _, err := r.Read(context.Background(), "db", kv2()); ErrorClass(err) != "server" {
		t.Fatalf("whole vault not paused: %v", err)
	}
}

// Steps: the vault sends a read and a sign-in to another server with 307.
// Expected: not followed, the other server gets nothing, class redirect; the
// sign-in counts as refused.
func TestRedirectsNotFollowed(t *testing.T) {
	var got atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { got.Add(1) }))
	defer other.Close()
	f := newFakeVault(t)
	f.read = func(w http.ResponseWriter, r *http.Request) bool {
		http.Redirect(w, r, other.URL+"/v1/x", http.StatusTemporaryRedirect)
		return true
	}
	r := newTestReader(t, f, nil)
	_, err := r.Read(context.Background(), "db", kv2())
	if ErrorClass(err) != "redirect" || got.Load() != 0 {
		t.Fatalf("read: %v, other got %d", err, got.Load())
	}
	f2 := newFakeVault(t)
	f2.login = func(w http.ResponseWriter, r *http.Request) bool {
		http.Redirect(w, r, other.URL+"/v1/auth/approle/login", http.StatusTemporaryRedirect)
		return true
	}
	r2 := newTestReader(t, f2, nil)
	_, err = r2.Read(context.Background(), "db", kv2())
	if ErrorClass(err) != "sign-in" || !strings.Contains(err.Error(), "another node") || got.Load() != 0 {
		t.Fatalf("sign-in: %v, other got %d", err, got.Load())
	}
	if s := readCount(t, r2.dir); s.Refusals != 1 {
		t.Fatalf("refusals %d", s.Refusals)
	}
}

// Steps: an http:// address; a vault whose certificate is not from the setup's
// CA; a plain-HTTP server behind an https:// address. Expected: the first is
// refused when the reader is made; the others fail with class tls and a hint,
// and no sign-in is sent.
func TestConnectionRules(t *testing.T) {
	f := newFakeVault(t)
	c := &Config{Version: 1, HashiCorp: &HashiCorp{Connection: Connection{Proxy: ProxyDirect}, Address: "http://vault.example:8200", AuthMount: "approle", RoleID: testRoleID}}
	if _, err := NewHashiCorp(c, Options{Own: func(context.Context, string) (credential.Secret, error) { return credential.Secret{}, nil }}); err == nil {
		t.Fatal("http accepted")
	}
	r := newTestReader(t, f, func(c *Config, _ *Options) { c.HashiCorp.CAPEM = otherCA(t) })
	_, err := r.Read(context.Background(), "db", kv2())
	if ErrorClass(err) != "tls" || !strings.Contains(err.Error(), "ca_file") {
		t.Fatalf("wrong CA: %v", err)
	}
	if n, _ := f.count(); n != 0 {
		t.Fatal("signed in over an untrusted connection")
	}
	plain := httptest.NewServer(http.NotFoundHandler())
	defer plain.Close()
	r3 := newTestReader(t, f, func(c *Config, _ *Options) { c.HashiCorp.Address = strings.Replace(plain.URL, "http:", "https:", 1) })
	if _, err := r3.Read(context.Background(), "db", kv2()); ErrorClass(err) != "tls" {
		t.Fatalf("plain http: %v", err)
	}
	if s, err := os.ReadFile(filepath.Join(r.dir, CountFile)); err == nil {
		if st, _ := decodeState(s); st.Refusals != 0 {
			t.Fatal("a try without a connection was counted")
		}
	}
}

// otherCA is a CA that signed nothing of the fake vault's.
func otherCA(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "other CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Steps: make the transport for a setup with a CA. Expected: the CA is the only
// root (no system roots), TLS 1.2 at least, HTTP/1.1 only, no compression, the
// header limit, no proxy for "direct".
func TestTransportRules(t *testing.T) {
	f := newFakeVault(t)
	tr, err := vaultTransport(HashiCorp{Connection: Connection{CAPEM: f.caPEM(), Proxy: ProxyDirect}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := x509.NewCertPool()
	want.AddCert(f.srv.Certificate())
	cfg := tr.TLSClientConfig
	if !cfg.RootCAs.Equal(want) || cfg.MinVersion < 0x0303 || tr.Protocols.HTTP2() || !tr.Protocols.HTTP1() ||
		!tr.DisableCompression || tr.MaxResponseHeaderBytes != maxHeader || tr.Proxy != nil || tr.TLSNextProto == nil {
		t.Fatalf("transport: %+v", tr)
	}
	if _, err := vaultTransport(HashiCorp{Connection: Connection{Proxy: ProxyCollector}}, nil); err == nil {
		t.Fatal("collector proxy without the collector's settings")
	}
}

// Steps: a well-formed answer larger than 1 MiB. Expected: class answer, and
// the error names the limit of the answer (not of the value).
func TestAnswerLimit(t *testing.T) {
	f := newFakeVault(t)
	f.data = map[string]any{testField: strings.Repeat("x", maxAnswer)}
	r := newTestReader(t, f, nil)
	_, err := r.Read(context.Background(), "db", kv2())
	if ErrorClass(err) != "answer" || !strings.Contains(err.Error(), fmt.Sprintf("larger than %d KiB", maxAnswer>>10)) {
		t.Fatalf("large: %v", err)
	}
}

// Steps: when the sign-in arrives at the vault, read the count file.
// Expected: the try is already in it.
func TestCountWrittenBeforeSignInArrives(t *testing.T) {
	f := newFakeVault(t)
	var r testReader
	var at uint32 = 99
	f.onLogin = func() { at = readCount(t, r.dir).Refusals }
	r = newTestReader(t, f, nil)
	if _, err := r.Read(context.Background(), "db", kv2()); err != nil {
		t.Fatal(err)
	}
	if at != 1 {
		t.Fatalf("count at arrival: %d", at)
	}
	if s := readCount(t, r.dir); s.Refusals != 0 {
		t.Fatalf("after success: %d", s.Refusals)
	}
}

// Steps: the count cannot be written when the connection is there. Expected:
// the secret id never reaches the vault, and the error says nothing was tried.
func TestNoCountNoSignIn(t *testing.T) {
	f := newFakeVault(t)
	r := newTestReader(t, f, nil)
	r.lim.store = &brokenStore{saveErr: errors.New("disk gone"), failSaveFrom: 1}
	_, err := r.Read(context.Background(), "db", kv2())
	if err == nil || !strings.Contains(err.Error(), "nothing was tried") {
		t.Fatalf("err %v", err)
	}
	if n, _ := f.count(); n != 0 {
		t.Fatal("the secret id was sent without a count")
	}
}

// Steps: the vault takes the sign-in and drops the connection without an
// answer. Expected: counted as refused; the next read does not sign in again
// for a minute (ErrSignInWait), and says when.
func TestLostAnswerIsCounted(t *testing.T) {
	f := newFakeVault(t)
	f.login = func(w http.ResponseWriter, _ *http.Request) bool {
		c, _, _ := w.(http.Hijacker).Hijack()
		_ = c.Close()
		return true
	}
	r := newTestReader(t, f, nil)
	_, err := r.Read(context.Background(), "db", kv2())
	if ErrorClass(err) != "sign-in" || !strings.Contains(err.Error(), "next try at") {
		t.Fatalf("lost: %v", err)
	}
	if s := readCount(t, r.dir); s.Refusals != 1 {
		t.Fatalf("refusals %d", s.Refusals)
	}
	_, err = r.Read(context.Background(), "db", kv2())
	if !errors.Is(err, ErrSignInWait) || ErrorClass(err) != "sign-in" {
		t.Fatalf("second: %v", err)
	}
	if n, _ := f.count(); n != 1 {
		t.Fatalf("%d sign-ins", n)
	}
}

// Steps: 400, 403 and 429 to a sign-in. Expected: class sign-in, the reason in
// our words, a wait afterwards, nothing secret.
func TestRefusedSignIns(t *testing.T) {
	for code, word := range map[int]string{400: "secret id wrong", 403: "locked", 429: "too many"} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			f := newFakeVault(t)
			f.login = func(w http.ResponseWriter, _ *http.Request) bool {
				w.WriteHeader(code)
				_, _ = w.Write([]byte(`{"errors":["` + testRoleID + `"]}`))
				return true
			}
			r := newTestReader(t, f, nil)
			_, err := r.Read(context.Background(), "db", kv2())
			if ErrorClass(err) != "sign-in" || !strings.Contains(err.Error(), word) {
				t.Fatalf("%v", err)
			}
			noSecrets(t, "error", err.Error())
			if _, err := r.Read(context.Background(), "db", kv2()); !errors.Is(err, ErrSignInWait) {
				t.Fatalf("no wait: %v", err)
			}
		})
	}
}

// Steps: a 503 to the sign-in; sys/health answers 200 twice. Expected: the
// next sign-in may come at once; sys/health went without token and namespace.
func TestHealthBringsSignInForward(t *testing.T) {
	f := newFakeVault(t)
	var first atomic.Bool
	first.Store(true)
	f.login = func(w http.ResponseWriter, _ *http.Request) bool {
		if first.Swap(false) {
			w.WriteHeader(503)
			return true
		}
		return false
	}
	r := newTestReader(t, f, nil)
	r.sleep = sleepCtx
	r.health = 10 * time.Millisecond
	if _, err := r.Read(context.Background(), "db", kv2()); ErrorClass(err) != "sign-in" {
		t.Fatalf("503: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !r.lim.early.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	r.vault = pause{} // the 503 paused nothing, but be sure
	if _, err := r.Read(context.Background(), "db2", kv2()); err != nil {
		t.Fatalf("after health: %v", err)
	}
	_, seen := f.count()
	for _, s := range seen {
		if s.URL.Path == "/v1/sys/health" && (s.Header.Get("X-Vault-Token") != "" || s.Header.Get("X-Vault-Namespace") != "") {
			t.Fatalf("health with %v", s.Header)
		}
	}
}

// Steps: a token with the root policy, and one of 2 hours. Expected: a note
// for each; the note holds nothing secret.
func TestLongOrRootTokenWarns(t *testing.T) {
	for name, set := range map[string]func(*fakeVault){
		"root": func(f *fakeVault) { f.policies = []string{"default", "root"} },
		"long": func(f *fakeVault) { f.lease = 7200 },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeVault(t)
			set(f)
			r := newTestReader(t, f, nil)
			if _, err := r.Read(context.Background(), "db", kv2()); err != nil {
				t.Fatal(err)
			}
			if len(*r.notes) != 1 || !strings.Contains((*r.notes)[0], "root policy") {
				t.Fatalf("notes %q", *r.notes)
			}
			noSecrets(t, "note", (*r.notes)[0])
		})
	}
}

// Steps: read, then Close. Expected: the token is revoked with revoke-self.
func TestCloseRevokesToken(t *testing.T) {
	f := newFakeVault(t)
	r := newTestReader(t, f, nil)
	if _, err := r.Read(context.Background(), "db", kv2()); err != nil {
		t.Fatal(err)
	}
	r.Close()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.revoked) != 1 || f.revoked[0] != testToken+"-1" {
		t.Fatalf("revoked %q", f.revoked)
	}
}

// Steps: a token is reused until 5 minutes, then replaced; the old one is
// revoked. Expected: one sign-in within 5 minutes, a second after.
func TestTokenReuse(t *testing.T) {
	f := newFakeVault(t)
	r := newTestReader(t, f, nil)
	start := time.Now()
	r.now = func() time.Time { return start }
	for i := 0; i < 3; i++ {
		if _, err := r.Read(context.Background(), "db", kv2()); err != nil {
			t.Fatal(err)
		}
	}
	r.now = func() time.Time { return start.Add(tokenReuse + time.Second) }
	if _, err := r.Read(context.Background(), "db", kv2()); err != nil {
		t.Fatal(err)
	}
	if n, _ := f.count(); n != 2 {
		t.Fatalf("%d sign-ins", n)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		f.mu.Lock()
		n := len(f.revoked)
		f.mu.Unlock()
		if n == 1 || time.Now().After(deadline) {
			if n != 1 {
				t.Fatal("the old token was not revoked")
			}
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Steps: a command (not the service) with a state directory that is a file.
// Expected: nothing is tried, the error says so; nothing secret in it.
func TestCommandWithoutCountFile(t *testing.T) {
	f := newFakeVault(t)
	file := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r := newTestReader(t, f, func(_ *Config, o *Options) { o.StateDir, o.Service = file, false })
	_, err := r.Read(context.Background(), "db", kv2())
	if err == nil || !strings.Contains(err.Error(), "nothing was tried") {
		t.Fatalf("err %v", err)
	}
	if n, seen := f.count(); n != 0 || len(seen) != 0 {
		t.Fatal("a request was sent")
	}
	noSecrets(t, "error", err.Error())
}

// Steps: a long list of failures. Expected: no error and no note holds the
// secret id, a token, the role id, the path, the field or the value, and none
// holds the URL.
func TestNothingSecretInErrors(t *testing.T) {
	var texts []string
	for _, code := range []int{400, 401, 403, 404, 405, 412, 429, 500, 503, 307} {
		f := newFakeVault(t)
		f.read = func(w http.ResponseWriter, r *http.Request) bool {
			if code == 307 {
				http.Redirect(w, r, "https://x.invalid/"+testPath, code)
				return true
			}
			w.WriteHeader(code)
			_, _ = io.WriteString(w, `{"errors":["`+testPath+testValue+`"]}`)
			return true
		}
		r := newTestReader(t, f, nil)
		if _, err := r.Read(context.Background(), "db", kv2()); err != nil {
			texts = append(texts, err.Error())
		}
		texts = append(texts, *r.notes...)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	_ = l.Close()
	f := newFakeVault(t)
	r := newTestReader(t, f, func(c *Config, _ *Options) { c.HashiCorp.Address = "https://" + addr })
	if _, err := r.Read(context.Background(), "db", kv2()); err != nil {
		texts = append(texts, err.Error())
	}
	if len(texts) < 10 {
		t.Fatalf("only %d texts", len(texts))
	}
	for _, s := range texts {
		noSecrets(t, "text", s)
		if strings.Contains(s, "https://") || strings.Contains(s, "/v1/") {
			t.Errorf("URL in %q", s)
		}
	}
}

// Steps: a sign-in with a wrong secret id is refused; the admin sets the right
// one. Expected: the changed secret id is tried at once, not after a minute.
func TestChangedSecretIDTriedAtOnce(t *testing.T) {
	f := newFakeVault(t)
	var secret atomic.Value
	secret.Store("WRONG-ONE")
	r := newTestReader(t, f, func(_ *Config, o *Options) {
		own := o.Own
		o.Own = func(ctx context.Context, ref string) (credential.Secret, error) {
			if ref == credential.RefVaultSecretID {
				return credential.NewSecret(secret.Load().(string)), nil
			}
			return own(ctx, ref)
		}
	})
	if _, err := r.Read(context.Background(), "db", kv2()); ErrorClass(err) != "sign-in" {
		t.Fatalf("wrong secret id: %v", err)
	}
	if _, err := r.Read(context.Background(), "db", kv2()); !errors.Is(err, ErrSignInWait) {
		t.Fatalf("same wrong secret id again: %v", err)
	}
	secret.Store(testSecretID)
	if _, err := r.Read(context.Background(), "db", kv2()); err != nil {
		t.Fatalf("changed secret id: %v", err)
	}
}

// Steps: a 503 to the sign-in; sys/health answers ready and not ready by
// turns, then ready only. Expected: one ready answer is not enough; two in a
// row bring the sign-in forward.
func TestHealthNeedsTwoReadyInARow(t *testing.T) {
	f := newFakeVault(t)
	var steady atomic.Bool
	f.healthOf = func(n int) int {
		if steady.Load() || n%2 == 1 {
			return 200
		}
		return 503
	}
	f.login = func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(503); return true }
	r := newTestReader(t, f, nil)
	r.sleep = sleepCtx
	r.health = 5 * time.Millisecond
	if _, err := r.Read(context.Background(), "db", kv2()); ErrorClass(err) != "sign-in" {
		t.Fatalf("503: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		f.mu.Lock()
		n := f.checks
		f.mu.Unlock()
		if n >= 8 || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if r.lim.early.Load() {
		t.Fatal("ready by turns brought the sign-in forward")
	}
	steady.Store(true)
	for !r.lim.early.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !r.lim.early.Load() {
		t.Fatal("two ready answers in a row did not bring it forward")
	}
}

// Steps: credential check signs in, reads with the version, asks for the
// token's rights; once allowed, once refused. Expected: the issuer and the
// lifetime of the token are known; version 7; the rights for the KV 2 path;
// a refusal is an error (the command says "rights not checked").
func TestCheckCalls(t *testing.T) {
	f := newFakeVault(t)
	f.caps = []string{"read", "update"}
	r := newTestReader(t, f, func(_ *Config, o *Options) { o.NoPause = true })
	if err := r.SignIn(context.Background()); err != nil {
		t.Fatal(err)
	}
	if info := r.LastSignIn(); info.TokenTTL != 300*time.Second || info.Issuer == "" {
		t.Fatalf("sign-in info %+v", info)
	}
	if _, v, err := r.ReadVersion(context.Background(), "db", kv2()); err != nil || v != 7 {
		t.Fatalf("version %d %v", v, err)
	}
	caps, err := r.Capabilities(context.Background(), []string{"secret/data/x"})
	if err != nil || strings.Join(caps["secret/data/x"], ",") != "read,update" {
		t.Fatalf("caps %v %v", caps, err)
	}
	f.mu.Lock()
	f.caps = nil
	f.mu.Unlock()
	if _, err := r.Capabilities(context.Background(), []string{"secret/data/x"}); err == nil {
		t.Fatal("refused rights check gave no error")
	}
	if n, _ := f.count(); n != 1 {
		t.Fatalf("%d sign-ins", n)
	}
}

// Steps: with NoPause (credential check), a 404 and then a second read.
// Expected: the second read asks the vault again.
func TestNoPauseAsksAgain(t *testing.T) {
	f := newFakeVault(t)
	f.read = func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(404); return true }
	r := newTestReader(t, f, func(_ *Config, o *Options) { o.NoPause = true })
	_, _ = r.Read(context.Background(), "db", kv2())
	_, before := f.count()
	_, _ = r.Read(context.Background(), "db", kv2())
	if _, after := f.count(); len(after) != len(before)+1 {
		t.Fatalf("%d requests, want one more", len(after)-len(before))
	}
}
