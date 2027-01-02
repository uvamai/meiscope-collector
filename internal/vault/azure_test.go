package vault

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/credential"
)

// Tests of the Azure Key Vault reader against fakes of Key Vault and Entra
// (TLS) and of the machine's identity service (plain http, as Microsoft
// documents it). Each test says its steps and the expected result. The words
// below are planted so that a test can see whether any of them shows up in an
// error, a log line or a printed struct.
const (
	azClientSecret = "CLIENTSECRET-31b7" //nolint:gosec // a word to search for, not a secret
	azToken        = "AZTOKEN-feed"
	azSecret       = "SECRETNAME-db"
	azValue        = "AZVALUE-42"
	azTenant       = "tenant.example"
	azClient       = "0f8fad5b-d9cb-469f-a165-70867728950e"
	azDescription  = "DESCRIPTIONWORD"
)

// fakeAzure answers like Key Vault, Entra and the identity service.
type fakeAzure struct {
	t                *testing.T
	kv, entra, imds  *httptest.Server
	mu               sync.Mutex
	tokens           int // tokens given
	entraLogins      int // sign-ins that reached Entra
	imdsCalls        int // token requests to the identity service
	life             int // expires_in of a token
	refused          map[string]bool
	kvAnswer         func(w http.ResponseWriter, r *http.Request) bool // true: answered
	entraAnswer      func(w http.ResponseWriter, r *http.Request) bool
	imdsAnswer       func(n int, w http.ResponseWriter, r *http.Request) bool
	kvSeen, imdsSeen []*http.Request
	value            map[string]any
}

func newFakeAzure(t *testing.T) *fakeAzure {
	f := &fakeAzure{t: t, life: 3599, refused: map[string]bool{}}
	f.value = map[string]any{"value": azValue + "\n", "id": "https://kv-meiscope.vault.azure.net/secrets/" + azSecret + "/0123", "attributes": map[string]any{"enabled": true}}
	f.kv = httptest.NewTLSServer(http.HandlerFunc(f.serveKV))
	f.entra = httptest.NewTLSServer(http.HandlerFunc(f.serveEntra))
	f.imds = httptest.NewServer(http.HandlerFunc(f.serveIMDS))
	t.Cleanup(func() { f.kv.Close(); f.entra.Close(); f.imds.Close() })
	return f
}

func (f *fakeAzure) newToken() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokens++
	return fmt.Sprintf("%s-%d", azToken, f.tokens)
}

func (f *fakeAzure) serveKV(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.kvSeen = append(f.kvSeen, r)
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	bad := f.refused[tok] || !strings.HasPrefix(tok, azToken)
	answer, value := f.kvAnswer, f.value
	f.mu.Unlock()
	if r.Method != http.MethodGet || r.URL.Query().Get("api-version") != azureAPI {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if bad {
		w.Header().Set("WWW-Authenticate", `Bearer authorization="https://login.example.org/evil", resource="https://evil.example"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if answer != nil && answer(w, r) {
		return
	}
	if r.URL.Path != "/secrets/"+azSecret {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	_ = json.NewEncoder(w).Encode(value)
}

func (f *fakeAzure) serveEntra(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || r.Method != http.MethodPost || r.URL.Path != "/"+azTenant+"/oauth2/v2.0/token" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.entraLogins++
	answer, life := f.entraAnswer, f.life
	f.mu.Unlock()
	if answer != nil && answer(w, r) {
		return
	}
	if r.PostForm.Get("client_secret") != azClientSecret || r.PostForm.Get("client_id") != azClient ||
		r.PostForm.Get("grant_type") != "client_credentials" || r.PostForm.Get("scope") != azureScope {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_client", "error_description": "AADSTS7000215: " + azDescription + " " + azClientSecret})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"token_type": "Bearer", "expires_in": life, "access_token": f.newToken()})
}

func (f *fakeAzure) serveIMDS(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.imdsCalls++
	n, answer, life := f.imdsCalls, f.imdsAnswer, f.life
	f.imdsSeen = append(f.imdsSeen, r)
	f.mu.Unlock()
	if r.Header.Get("Metadata") != "true" || r.URL.Path != "/metadata/identity/oauth2/token" ||
		r.URL.Query().Get("resource") != azureResource || r.URL.Query().Get("api-version") != imdsVersion {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if answer != nil && answer(n, w, r) {
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"token_type": "Bearer", "expires_in": fmt.Sprint(life), "access_token": f.newToken()})
}

func (f *fakeAzure) counts() (tokens, entra, imds, kv int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tokens, f.entraLogins, f.imdsCalls, len(f.kvSeen)
}

type azTestReader struct {
	*AzureReader
	clock *fakeClock
	dir   string
	notes *[]string
	slept *[]time.Duration
	now   *time.Time
}

func azEntry() Entry { return Entry{Secret: azSecret} }

func hostOf(s *httptest.Server) string { u, _ := url.Parse(s.URL); return u.Host }

func newAzTestReader(t *testing.T, f *fakeAzure, auth string, change func(*Config, *Options)) azTestReader {
	t.Helper()
	c := &Config{Version: 1, Azure: &Azure{
		Connection: Connection{CAPEM: string(pemOf(f.kv)), Proxy: ProxyDirect},
		Vault:      "kv-meiscope", Auth: auth,
	}}
	if auth == AuthClientSecret {
		c.Azure.TenantID, c.Azure.ClientID = azTenant, azClient
	}
	var notes []string
	var nmu sync.Mutex
	o := Options{
		StateDir: t.TempDir(), Service: true,
		Own: func(_ context.Context, ref string) (credential.Secret, error) {
			switch ref {
			case credential.RefVaultClientSecret:
				return credential.NewSecret(azClientSecret), nil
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
	r, err := NewAzure(c, o)
	if err != nil {
		t.Fatal(err)
	}
	r.host, r.login, r.imds = hostOf(f.kv), hostOf(f.entra), hostOf(f.imds)
	clock := newClock()
	if r.lim != nil {
		r.lim.clock = clock
	}
	now := time.Now()
	r.now = func() time.Time { return now }
	var slept []time.Duration
	var smu sync.Mutex
	r.sleep = func(ctx context.Context, d time.Duration) error {
		smu.Lock()
		slept = append(slept, d)
		smu.Unlock()
		return ctx.Err()
	}
	t.Cleanup(r.Close)
	return azTestReader{AzureReader: r, clock: clock, dir: o.StateDir, notes: &notes, slept: &slept, now: &now}
}

func (r azTestReader) later(d time.Duration) {
	n := r.now.Add(d)
	*r.now = n
	r.AzureReader.now = func() time.Time { return n }
}

func pemOf(s *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
}

// noAzSecrets fails if text holds the client secret, a token, the value, the
// name of the secret or Entra's description.
func noAzSecrets(t *testing.T, what, text string) {
	t.Helper()
	for _, s := range []string{azClientSecret, azToken, azValue, azSecret, azDescription} {
		if strings.Contains(text, s) {
			t.Errorf("%s holds %q: %s", what, s, text)
		}
	}
}

// Steps: read one secret with a managed identity, then with a client secret.
// Expected: the value without its line end; the identity service is asked
// with Metadata: true and the Key Vault resource, directly; Entra gets the
// form with the client secret and the Key Vault scope; Key Vault gets GET
// /secrets/NAME?api-version=2025-07-01 with the token; nothing else is asked.
func TestAzureReadBothWays(t *testing.T) {
	for _, auth := range []string{AuthManagedIdentity, AuthClientSecret} {
		f := newFakeAzure(t)
		r := newAzTestReader(t, f, auth, func(c *Config, _ *Options) {
			if auth == AuthManagedIdentity {
				c.Azure.ClientID = azClient
			}
		})
		v, err := r.Read(context.Background(), "db", azEntry())
		if err != nil || v.Reveal() != azValue {
			t.Fatalf("%s: %q, %v", auth, v.Reveal(), err)
		}
		tokens, entra, imds, kv := f.counts()
		if tokens != 1 || kv != 1 {
			t.Errorf("%s: %d tokens, %d reads", auth, tokens, kv)
		}
		if auth == AuthManagedIdentity {
			if entra != 0 || imds != 1 || f.imdsSeen[0].URL.Query().Get("client_id") != azClient {
				t.Errorf("managed identity: entra %d, imds %d", entra, imds)
			}
		} else {
			if entra != 1 || imds != 0 {
				t.Errorf("client secret: entra %d, imds %d", entra, imds)
			}
			if _, err := os.Stat(filepath.Join(r.dir, CountFile)); err != nil {
				t.Errorf("the sign-in was not counted: %v", err)
			}
		}
		if got := f.kvSeen[0].Header.Get("Authorization"); got != "Bearer "+azToken+"-1" {
			t.Errorf("%s: authorization %q", auth, got)
		}
		st, _ := r.Status()
		if st["db"].LastSuccess.IsZero() {
			t.Errorf("%s: status %+v", auth, st)
		}
	}
}

// Steps: 50 reads at once. Expected: one token, 50 reads.
func TestAzureParallelReadsOneToken(t *testing.T) {
	for _, auth := range []string{AuthManagedIdentity, AuthClientSecret} {
		f := newFakeAzure(t)
		r := newAzTestReader(t, f, auth, nil)
		var wg sync.WaitGroup
		errs := make(chan error, 50)
		for range 50 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := r.Read(context.Background(), "db", azEntry()); err != nil {
					errs <- err
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Error(err)
		}
		if tokens, _, _, kv := f.counts(); tokens != 1 || kv != 50 {
			t.Errorf("%s: %d tokens, %d reads", auth, tokens, kv)
		}
	}
}

// Steps: each answer of Key Vault in turn. Expected: the class and the words
// of the message, the number of requests and of pauses slept, and a pause:
// a second read of the same name sends nothing.
func TestAzureKeyVaultAnswers(t *testing.T) {
	for _, tc := range []struct {
		name     string
		answer   func(n int, w http.ResponseWriter) bool
		class    string
		words    string
		requests int
		slept    string
		allPause bool
	}{
		{"403", func(_ int, w http.ResponseWriter) bool { w.WriteHeader(403); return true }, "refused", "disabled or not allowed", 1, "[]", false},
		{"404", func(_ int, w http.ResponseWriter) bool { w.WriteHeader(404); return true }, "not-found", "no secret of this name", 1, "[]", false},
		{"429", func(_ int, w http.ResponseWriter) bool { w.WriteHeader(429); return true }, "server", "too many requests", 4, "[1s 2s 4s]", true},
		{"429 retry-after", func(_ int, w http.ResponseWriter) bool {
			w.Header().Set("Retry-After", "3")
			w.WriteHeader(429)
			return true
		}, "server", "too many requests", 4, "[3s 3s 3s]", true},
		{"503", func(_ int, w http.ResponseWriter) bool { w.WriteHeader(503); return true }, "server", "not available (HTTP 503)", 3, "[1s 2s]", true},
		{"500", func(_ int, w http.ResponseWriter) bool { w.WriteHeader(500); return true }, "server", "not available (HTTP 500)", 3, "[1s 2s]", true},
		{"418", func(_ int, w http.ResponseWriter) bool { w.WriteHeader(418); return true }, "answer", "unexpected answer, HTTP 418", 1, "[]", false},
		{"not json", func(_ int, w http.ResponseWriter) bool { _, _ = w.Write([]byte("<html>" + azValue)); return true }, "answer", "unexpected answer, HTTP 200", 1, "[]", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAzure(t)
			n := 0
			f.kvAnswer = func(w http.ResponseWriter, _ *http.Request) bool { n++; return tc.answer(n, w) }
			r := newAzTestReader(t, f, AuthManagedIdentity, nil)
			_, err := r.Read(context.Background(), "db", azEntry())
			if err == nil || ErrorClass(err) != tc.class || !strings.Contains(err.Error(), tc.words) || errors.Is(err, credential.ErrNotFound) {
				t.Fatalf("%v (class %s)", err, ErrorClass(err))
			}
			noAzSecrets(t, "error", err.Error())
			if _, _, _, kv := f.counts(); kv != tc.requests {
				t.Errorf("%d requests", kv)
			}
			if got := fmt.Sprint(*r.slept); got != tc.slept {
				t.Errorf("slept %s", got)
			}
			_, again := r.Read(context.Background(), "db", azEntry())
			_, other := r.Read(context.Background(), "other", azEntry())
			if _, _, _, kv := f.counts(); again == nil || kv != tc.requests+map[bool]int{true: 0, false: 1}[tc.allPause] {
				t.Errorf("no pause: %v, %d requests, other %v", again, kv, other)
			}
			r.later(pauseName + time.Second)
			f.kvAnswer = nil
			if _, err := r.Read(context.Background(), "db", azEntry()); err != nil {
				t.Errorf("after the pause: %v", err)
			}
		})
	}
}

// Steps: a 500 once, then the value. Expected: the value, after one pause of 1 s.
func TestAzureRetryThenValue(t *testing.T) {
	f := newFakeAzure(t)
	n := 0
	f.kvAnswer = func(w http.ResponseWriter, _ *http.Request) bool {
		n++
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		}
		return false
	}
	r := newAzTestReader(t, f, AuthManagedIdentity, nil)
	if v, err := r.Read(context.Background(), "db", azEntry()); err != nil || v.Reveal() != azValue || fmt.Sprint(*r.slept) != "[1s]" {
		t.Fatalf("%v, slept %v", err, *r.slept)
	}
}

// Steps: (a) a reused token that Key Vault no longer accepts, as when it ends
// or is revoked during the run; (b) a fresh token that is refused; (c) the
// token's time runs out on our clock. Expected: (a) one new token and the
// value; (b) no second token, "does not accept the token"; the challenge's
// other address is not used; (c) a new token 5 minutes before the end.
func TestAzureTokenEndsDuringRun(t *testing.T) {
	for _, auth := range []string{AuthManagedIdentity, AuthClientSecret} {
		f := newFakeAzure(t)
		r := newAzTestReader(t, f, auth, nil)
		if _, err := r.Read(context.Background(), "db", azEntry()); err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		f.refused[azToken+"-1"] = true
		f.mu.Unlock()
		if v, err := r.Read(context.Background(), "db", azEntry()); err != nil || v.Reveal() != azValue {
			t.Fatalf("%s (a): %v", auth, err)
		}
		if tokens, _, _, kv := f.counts(); tokens != 2 || kv != 3 {
			t.Errorf("%s (a): %d tokens, %d reads", auth, tokens, kv)
		}
		r.later(time.Duration(f.life)*time.Second - tokenEarly - time.Second)
		if _, err := r.Read(context.Background(), "db", azEntry()); err != nil {
			t.Fatal(err)
		}
		if tokens, _, _, _ := f.counts(); tokens != 2 {
			t.Errorf("%s (c): a new token too early: %d", auth, tokens)
		}
		r.later(2 * time.Second)
		if _, err := r.Read(context.Background(), "db", azEntry()); err != nil {
			t.Fatal(err)
		}
		if tokens, _, _, _ := f.counts(); tokens != 3 {
			t.Errorf("%s (c): no new token 5 minutes before the end: %d", auth, tokens)
		}
	}
	f := newFakeAzure(t)
	f.kvAnswer = func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(http.StatusUnauthorized); return true }
	r := newAzTestReader(t, f, AuthManagedIdentity, nil)
	_, err := r.Read(context.Background(), "db", azEntry())
	if err == nil || !strings.Contains(err.Error(), "does not accept the token") || ErrorClass(err) != "refused" {
		t.Fatalf("(b): %v", err)
	}
	if tokens, _, _, kv := f.counts(); tokens != 1 || kv != 1 {
		t.Errorf("(b): %d tokens, %d reads", tokens, kv)
	}
}

// Steps: tokens of 2 minutes. Expected: each is used for one minute only.
func TestAzureShortToken(t *testing.T) {
	f := newFakeAzure(t)
	f.life = 120
	r := newAzTestReader(t, f, AuthManagedIdentity, nil)
	for _, d := range []time.Duration{0, 59 * time.Second, 2 * time.Second} {
		r.later(d)
		if _, err := r.Read(context.Background(), "db", azEntry()); err != nil {
			t.Fatal(err)
		}
	}
	if tokens, _, _, _ := f.counts(); tokens != 2 {
		t.Errorf("%d tokens", tokens)
	}
}

// Steps: the identity service answers 410 twice, then gives a token; then it
// answers only 503; then 400; then it is not there. Expected: the value after
// pauses of 1 and 2 s; then 5 tries and "not ready"; "no managed identity";
// "cannot be reached". Nothing of these is counted as a sign-in.
func TestAzureIdentityService(t *testing.T) {
	f := newFakeAzure(t)
	f.imdsAnswer = func(n int, w http.ResponseWriter, _ *http.Request) bool {
		if n <= 2 {
			w.WriteHeader(http.StatusGone)
			return true
		}
		return false
	}
	r := newAzTestReader(t, f, AuthManagedIdentity, nil)
	if _, err := r.Read(context.Background(), "db", azEntry()); err != nil || fmt.Sprint(*r.slept) != "[1s 2s]" {
		t.Fatalf("%v, slept %v", err, *r.slept)
	}
	for _, tc := range []struct {
		code  int
		words string
		calls int
	}{{503, "not ready (HTTP 503)", 5}, {429, "not ready (HTTP 429)", 5}, {400, "no managed identity", 1}, {0, "cannot be reached", 0}} {
		f := newFakeAzure(t)
		f.imdsAnswer = func(_ int, w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(tc.code); return true }
		r := newAzTestReader(t, f, AuthManagedIdentity, nil)
		if tc.code == 0 {
			f.imds.Close()
		}
		_, err := r.Read(context.Background(), "db", azEntry())
		if err == nil || !strings.Contains(err.Error(), tc.words) || ErrorClass(err) != "sign-in" {
			t.Errorf("%d: %v", tc.code, err)
		}
		if _, _, imds, kv := f.counts(); imds != tc.calls || kv != 0 {
			t.Errorf("%d: %d calls, %d reads", tc.code, imds, kv)
		}
		if _, err := os.Stat(filepath.Join(r.dir, CountFile)); err == nil {
			t.Errorf("%d: a count file for a managed identity", tc.code)
		}
	}
}

// Steps: a wrong client secret, read twice; then 500 and 429 from Entra.
// Expected: "sign-in refused (HTTP 401, error invalid_client)" with the next
// try, Entra's description is not repeated; the second read sends nothing
// (the count file's limit); 500 is "not available".
func TestAzureEntraRefusedIsCounted(t *testing.T) {
	f := newFakeAzure(t)
	r := newAzTestReader(t, f, AuthClientSecret, func(_ *Config, o *Options) {
		own := o.Own
		o.Own = func(ctx context.Context, ref string) (credential.Secret, error) {
			if ref == credential.RefVaultClientSecret {
				return credential.NewSecret("wrong" + azClientSecret), nil
			}
			return own(ctx, ref)
		}
	})
	_, err := r.Read(context.Background(), "db", azEntry())
	if err == nil || !strings.Contains(err.Error(), "sign-in refused (HTTP 401, error invalid_client)") || !strings.Contains(err.Error(), "next try at") {
		t.Fatalf("%v", err)
	}
	noAzSecrets(t, "error", err.Error())
	_, err = r.Read(context.Background(), "db", azEntry())
	if _, entra, _, _ := f.counts(); entra != 1 || !errors.Is(err, ErrSignInWait) {
		t.Errorf("%d sign-ins, %v", entra, err)
	}
	for code, words := range map[int]string{500: "Entra is not available (HTTP 500)", 429: "too many requests (HTTP 429)"} {
		f := newFakeAzure(t)
		f.entraAnswer = func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(code); return true }
		r := newAzTestReader(t, f, AuthClientSecret, nil)
		if _, err := r.Read(context.Background(), "db", azEntry()); err == nil || !strings.Contains(err.Error(), words) {
			t.Errorf("%d: %v", code, err)
		}
	}
}

// Steps: the client secret is not in the credential file, or empty.
// Expected: the error names vault_client_secret; nothing is sent.
func TestAzureNoClientSecret(t *testing.T) {
	for name, own := range map[string]OwnFunc{
		"missing": func(context.Context, string) (credential.Secret, error) {
			return credential.Secret{}, credential.ErrNotFound
		},
		"empty": func(context.Context, string) (credential.Secret, error) { return credential.NewSecret(""), nil },
	} {
		f := newFakeAzure(t)
		r := newAzTestReader(t, f, AuthClientSecret, func(_ *Config, o *Options) { o.Own = own })
		_, err := r.Read(context.Background(), "db", azEntry())
		if err == nil || !strings.Contains(err.Error(), credential.RefVaultClientSecret) || errors.Is(err, credential.ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
		if _, entra, _, _ := f.counts(); entra != 0 {
			t.Errorf("%s: %d sign-ins", name, entra)
		}
	}
}

// Steps: (a) setups whose vault is a host, a domain or a URL; (b) a request
// of the reader to another host, with the token; (c) Key Vault sends us on to
// that host; (d) the identity service's transport dials another address.
// Expected: (a) refused by Parse; (b) refused before it is sent, the other
// host sees nothing; (c) "does not follow", the other host sees nothing; (d)
// refused.
func TestAzureWrongHostRefused(t *testing.T) {
	for _, v := range []string{"evil.example.com", "kv-x.vault.azure.net", "https://kv-x", "kv-x:443", "KV-X"} {
		s := `{"version":1,"azure":{"vault":"` + v + `","auth":"managed_identity"},"credentials":{"api_token":{"secret":"api-token"}}}`
		if _, err := Parse([]byte(s), Env{}); err == nil {
			t.Errorf("vault %q: accepted", v)
		}
	}
	other := 0
	evil := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { other++ }))
	defer evil.Close()
	f := newFakeAzure(t)
	r := newAzTestReader(t, f, AuthClientSecret, nil)
	req, _ := http.NewRequest(http.MethodGet, evil.URL+"/secrets/x", nil)
	req.Header.Set("Authorization", "Bearer "+azToken)
	if _, err := r.hc.Do(req); !errors.Is(err, errHost) { //nolint:bodyclose // refused: there is no answer
		t.Errorf("(b): %v", err)
	}
	req, _ = http.NewRequest(http.MethodGet, "http://"+r.host+"/secrets/x", nil)
	if _, err := r.hc.Do(req); !errors.Is(err, errHost) { //nolint:bodyclose // refused: there is no answer
		t.Errorf("(b) plain http: %v", err)
	}
	f.kvAnswer = func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Location", evil.URL+"/secrets/"+azSecret)
		w.WriteHeader(http.StatusTemporaryRedirect)
		return true
	}
	_, err := r.Read(context.Background(), "db", azEntry())
	if err == nil || ErrorClass(err) != "redirect" || !strings.Contains(err.Error(), "does not follow") {
		t.Errorf("(c): %v", err)
	}
	if other != 0 {
		t.Errorf("the other host got %d requests", other)
	}
	req, _ = http.NewRequest(http.MethodGet, "http://"+hostOf(evil)+"/metadata/identity/oauth2/token", nil)
	if _, err := r.imdsTransport().RoundTrip(req); err == nil || !strings.Contains(err.Error(), "own address only") { //nolint:bodyclose // refused: there is no answer
		t.Errorf("(d): %v", err)
	}
	if _, err := r.imdsc.Do(req); !errors.Is(err, errHost) { //nolint:bodyclose // refused: there is no answer
		t.Errorf("(d) client: %v", err)
	}
}

// Steps: Key Vault's certificate from another CA, and the setup's CA for it.
// Expected: "certificate not trusted", class tls, no token sent to it.
func TestAzureCertificateChecked(t *testing.T) {
	f := newFakeAzure(t)
	r := newAzTestReader(t, f, AuthManagedIdentity, func(c *Config, _ *Options) { c.Azure.CAPEM = otherCA(t) })
	_, err := r.Read(context.Background(), "db", azEntry())
	if err == nil || ErrorClass(err) != "tls" || !strings.Contains(err.Error(), "not trusted") {
		t.Fatalf("%v", err)
	}
	if _, _, _, kv := f.counts(); kv != 0 {
		t.Errorf("%d reads", kv)
	}
}

// Steps: answers with a secret that belongs to a certificate (managed, kid,
// content types), a disabled, empty or oversized one, one with a private
// key, and one without a value. Expected: each refused, the value nowhere.
func TestAzureValueChecks(t *testing.T) {
	key := "-----BEGIN RSA PRIVATE KEY-----\nMIIB" + azValue + "\n-----END RSA PRIVATE KEY-----"
	for name, tc := range map[string]struct {
		change map[string]any
		words  string
	}{
		"managed":  {map[string]any{"managed": true}, "belongs to a certificate"},
		"kid":      {map[string]any{"kid": "https://kv-meiscope.vault.azure.net/keys/x/1"}, "belongs to a certificate"},
		"pkcs12":   {map[string]any{"contentType": "application/x-pkcs12"}, "belongs to a certificate"},
		"pem":      {map[string]any{"contentType": " Application/X-PEM-File"}, "belongs to a certificate"},
		"disabled": {map[string]any{"attributes": map[string]any{"enabled": false}}, "disabled"},
		"empty":    {map[string]any{"value": "\r\n"}, "empty"},
		"large":    {map[string]any{"value": strings.Repeat("x", maxValue+1)}, "larger than 64 KiB"},
		"key":      {map[string]any{"value": key}, "private key"},
		"no value": {map[string]any{"value": nil}, "unexpected answer"},
	} {
		f := newFakeAzure(t)
		for k, v := range tc.change {
			f.value[k] = v
		}
		r := newAzTestReader(t, f, AuthManagedIdentity, nil)
		_, err := r.Read(context.Background(), "db", azEntry())
		if err == nil || !strings.Contains(err.Error(), tc.words) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		noAzSecrets(t, name, err.Error())
	}
}

// Steps: an answer over 1 MiB. Expected: refused, not cut.
func TestAzureAnswerLimit(t *testing.T) {
	f := newFakeAzure(t)
	f.kvAnswer = func(w http.ResponseWriter, _ *http.Request) bool {
		_, _ = w.Write([]byte(`{"value":"` + strings.Repeat("x", maxAnswer) + `"}`))
		return true
	}
	r := newAzTestReader(t, f, AuthManagedIdentity, nil)
	if _, err := r.Read(context.Background(), "db", azEntry()); err == nil || !strings.Contains(err.Error(), "larger than 1024 KiB") {
		t.Fatalf("%v", err)
	}
}

// Steps: every kind of failure, with both ways of signing in; then the reader
// printed with %v, %+v and %#v after a good read. Expected: no planted word
// (client secret, token, value, name of the secret, Entra's description) in
// any error, log note, status or printed form.
func TestAzureNothingSecretInErrors(t *testing.T) {
	var texts []string
	for _, auth := range []string{AuthManagedIdentity, AuthClientSecret} {
		for _, code := range []int{401, 403, 404, 429, 500, 503, 418, 307} {
			f := newFakeAzure(t)
			f.kvAnswer = func(w http.ResponseWriter, _ *http.Request) bool {
				w.Header().Set("Location", "https://"+azSecret+".example/"+azValue)
				w.WriteHeader(code)
				_, _ = w.Write([]byte(`{"error":{"code":"Forbidden","message":"` + azSecret + " " + azValue + `"}}`))
				return true
			}
			r := newAzTestReader(t, f, auth, nil)
			_, err := r.Read(context.Background(), "db", azEntry())
			if err == nil {
				t.Fatalf("%s %d: no error", auth, code)
			}
			texts = append(texts, err.Error(), fmt.Sprintf("%v %+v %#v", err, err, err))
			texts = append(texts, *r.notes...)
			st, _ := r.Status()
			texts = append(texts, fmt.Sprintf("%+v", st))
		}
		f := newFakeAzure(t)
		f.entraAnswer = func(w http.ResponseWriter, _ *http.Request) bool {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"` + azDescription + `","error_description":"` + azClientSecret + `"}`))
			return true
		}
		f.imdsAnswer = func(_ int, w http.ResponseWriter, _ *http.Request) bool {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_request","error_description":"` + azDescription + `"}`))
			return true
		}
		r := newAzTestReader(t, f, auth, nil)
		_, err := r.Read(context.Background(), "db", azEntry())
		if err == nil {
			t.Fatalf("%s: no error from the sign-in", auth)
		}
		texts = append(texts, err.Error())
		texts = append(texts, *r.notes...)
		f = newFakeAzure(t)
		r = newAzTestReader(t, f, auth, nil)
		if _, err := r.Read(context.Background(), "db", azEntry()); err != nil {
			t.Fatal(err)
		}
		texts = append(texts, fmt.Sprintf("%v %+v %#v", r.AzureReader, r.AzureReader, r.AzureReader), fmt.Sprintf("%+v", r.LastSignIn()))
		texts = append(texts, *r.notes...)
	}
	for _, s := range texts {
		noAzSecrets(t, "text", s)
	}
}

// Steps: the calls of credential check. Expected: a sign-in with its token
// life; the issuers of both hosts for a client secret; version 0; rights
// cannot be asked.
func TestAzureCheckCalls(t *testing.T) {
	f := newFakeAzure(t)
	r := newAzTestReader(t, f, AuthClientSecret, nil)
	if err := r.SignIn(context.Background()); err != nil || r.LastSignIn().TokenTTL != time.Duration(f.life)*time.Second || r.LastSignIn().Issuer == "" {
		t.Fatalf("%v, %+v", err, r.LastSignIn())
	}
	if _, version, err := r.ReadVersion(context.Background(), "db", azEntry()); err != nil || version != 0 {
		t.Fatalf("%d, %v", version, err)
	}
	if is := r.Issuers(); len(is) != 2 || is[r.host] == "" || is[r.login] == "" {
		t.Errorf("issuers %v", is)
	}
	if _, err := r.Capabilities(context.Background(), nil); !errors.Is(err, ErrNoRights) {
		t.Errorf("%v", err)
	}
	if tokens, entra, _, _ := f.counts(); tokens != 1 || entra != 1 {
		t.Errorf("%d tokens, %d sign-ins", tokens, entra)
	}
}

// Steps: a reader for a HashiCorp setup, and an Azure setup with a client
// secret but no credential file. Expected: both refused.
func TestAzureReaderNeedsItsSetup(t *testing.T) {
	if _, err := NewAzure(&Config{HashiCorp: &HashiCorp{}}, Options{}); err == nil {
		t.Error("a HashiCorp setup")
	}
	c := &Config{Azure: &Azure{Vault: "kv-meiscope", Auth: AuthClientSecret, TenantID: azTenant, ClientID: azClient, Connection: Connection{Proxy: ProxyDirect}}}
	if _, err := NewAzure(c, Options{}); err == nil {
		t.Error("no credential file")
	}
	if got := c.Address(); got != "https://kv-meiscope.vault.azure.net" {
		t.Errorf("address %q", got)
	}
}

// TestAzureLive reads one secret from a real Azure Key Vault. It is skipped
// unless MEISCOPE_AZURE_VAULT_TEST=1; it needs MEISCOPE_AZURE_VAULT (name),
// MEISCOPE_AZURE_SECRET (name of a secret), MEISCOPE_AZURE_AUTH
// (managed_identity or client_secret) and, for client_secret,
// MEISCOPE_AZURE_TENANT_ID, MEISCOPE_AZURE_CLIENT_ID and
// MEISCOPE_AZURE_CLIENT_SECRET; MEISCOPE_AZURE_CLIENT_ID also selects a
// user-assigned managed identity. Never in public CI. The value is not
// printed.
func TestAzureLive(t *testing.T) {
	if os.Getenv("MEISCOPE_AZURE_VAULT_TEST") != "1" {
		t.Skip("set MEISCOPE_AZURE_VAULT_TEST=1 and the MEISCOPE_AZURE_* variables to read a real Azure Key Vault")
	}
	a := &Azure{
		Vault: os.Getenv("MEISCOPE_AZURE_VAULT"), Auth: os.Getenv("MEISCOPE_AZURE_AUTH"),
		TenantID: os.Getenv("MEISCOPE_AZURE_TENANT_ID"), ClientID: os.Getenv("MEISCOPE_AZURE_CLIENT_ID"),
	}
	c := &Config{Version: 1, Azure: a, Credentials: map[string]Entry{"live": {Secret: os.Getenv("MEISCOPE_AZURE_SECRET")}}}
	if err := c.check(Env{}); err != nil {
		t.Fatal(err)
	}
	r, err := NewAzure(c, Options{
		StateDir: t.TempDir(),
		Own: func(_ context.Context, ref string) (credential.Secret, error) {
			if ref == credential.RefVaultClientSecret {
				return credential.NewSecret(os.Getenv("MEISCOPE_AZURE_CLIENT_SECRET")), nil
			}
			return credential.Secret{}, credential.ErrNotFound
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	v, err := r.Read(context.Background(), "live", c.Credentials["live"])
	if err != nil || v.Empty() {
		t.Fatalf("%v", err)
	}
	t.Logf("read %d bytes; issuers %v", len(v.Reveal()), r.Issuers())
}
