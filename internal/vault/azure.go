package vault

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/redirect"
)

// Azure Key Vault: the one API call the reader makes, and where its tokens
// come from. Only the public Azure cloud.
const (
	azureAPI      = "2025-07-01"
	azureSuffix   = ".vault.azure.net"
	azureLogin    = "login.microsoftonline.com"
	azureIMDS     = "169.254.169.254:80" // fixed; plain http, never through a proxy
	azureScope    = "https://vault.azure.net/.default"
	azureResource = "https://vault.azure.net"
	imdsVersion   = "2018-02-01"
	imdsRetries   = 4 // after 1, 2, 4 and 8 s, within the time of the credential
	// tokenEarly: a token is not used in its last five minutes.
	tokenEarly = 5 * time.Minute
)

// AzureHost is the host of the Key Vault a setup names.
func AzureHost(a *Azure) string { return a.Vault + azureSuffix }

// AzureReader reads secrets from an Azure Key Vault with the Get Secret call
// only. It signs in with the machine's managed identity, or with an app
// registration whose client secret is in the credential file. The access
// token stays in memory; it cannot be revoked by us.
type AzureReader struct {
	a       Azure
	host    string // the vault's host and port
	login   string // Entra's host and port
	imds    string // the identity service's host and port
	hc      *http.Client
	imdsc   *http.Client
	own     OwnFunc
	lim     *limiter
	noPause bool
	now     func() time.Time
	sleep   func(context.Context, time.Duration) error

	signMu sync.Mutex
	mu     sync.Mutex
	tok    *azureToken
	vault  pause
	names  map[string]pause
	status map[string]NameStatus
	last   SignInInfo
	issuer map[string]string // host: issuer of its certificate
}

type azureToken struct {
	v     credential.Secret
	until time.Time
}

// NewAzure returns the reader for c, which has an Azure section.
func NewAzure(c *Config, o Options) (*AzureReader, error) {
	if c.Azure == nil {
		return nil, errors.New("not an Azure Key Vault setup")
	}
	a := *c.Azure
	if !azureVault.MatchString(a.Vault) {
		return nil, errors.New("azure: vault: want the name of the Key Vault, without the domain")
	}
	if a.Auth == AuthClientSecret && o.Own == nil {
		return nil, errors.New("the reader needs the credential file")
	}
	r := &AzureReader{
		a: a, host: AzureHost(&a), login: azureLogin, imds: azureIMDS, own: o.Own, noPause: o.NoPause,
		now: time.Now, sleep: sleepCtx,
		names: map[string]pause{}, status: map[string]NameStatus{}, issuer: map[string]string{},
	}
	t, err := vaultTransport(a.Connection, o.ProxyBase)
	if err != nil {
		return nil, err
	}
	r.hc = &http.Client{Transport: &hostGuard{next: t, scheme: "https", allow: r.allowed}, CheckRedirect: redirect.Refuse, Timeout: requestTime}
	r.imdsc = &http.Client{Transport: &hostGuard{next: r.imdsTransport(), scheme: "http", allow: func() []string { return []string{r.imds} }}, CheckRedirect: redirect.Refuse, Timeout: requestTime}
	if a.Auth == AuthClientSecret {
		r.lim = &limiter{store: &fileStore{dir: o.StateDir}, clock: systemClock{}, service: o.Service, note: o.Note}
	}
	return r, nil
}

// allowed are the hosts the reader may reach over TLS: the vault, and Entra
// with a client secret.
func (r *AzureReader) allowed() []string {
	if r.a.Auth == AuthClientSecret {
		return []string{r.host, r.login}
	}
	return []string{r.host}
}

// imdsTransport reaches the identity service at its fixed address and nothing
// else, without a proxy, over HTTP/1.1.
func (r *AzureReader) imdsTransport() *http.Transport {
	d := &net.Dialer{Timeout: requestTime}
	p := new(http.Protocols)
	p.SetHTTP1(true)
	return &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != r.imds {
				return nil, errors.New("the identity service is reached at its own address only")
			}
			return d.DialContext(ctx, network, addr)
		},
		Protocols: p, DisableCompression: true, MaxResponseHeaderBytes: maxHeader,
		ResponseHeaderTimeout: requestTime, IdleConnTimeout: 30 * time.Second, MaxIdleConnsPerHost: 1,
	}
}

// errHost: a request to a host the setup does not name. It is never sent.
var errHost = errors.New("the collector sends requests of the vault only to the vault's own hosts")

// hostGuard refuses every request whose scheme or host is not allowed, before
// anything is sent: a token or secret can reach no other place.
type hostGuard struct {
	next   http.RoundTripper
	scheme string
	allow  func() []string
}

func (g *hostGuard) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != g.scheme || !slices.Contains(g.allow(), req.URL.Host) {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, errHost
	}
	return g.next.RoundTrip(req)
}

// CloseIdleConnections passes on to the transport.
func (g *hostGuard) CloseIdleConnections() {
	if c, ok := g.next.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

func (r *AzureReader) fail(class string, wait time.Duration, all bool, format string, a ...any) *Error {
	return failAt(r.host, class, wait, all, format, a...)
}

// Read implements Reader.
func (r *AzureReader) Read(ctx context.Context, name string, e Entry) (credential.Secret, error) {
	if err := r.paused(name); err != nil {
		return credential.Secret{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, credentialTime)
	defer cancel()
	v, err := r.readOnce(ctx, e)
	r.after(name, err)
	return v, err
}

func (r *AzureReader) readOnce(ctx context.Context, e Entry) (credential.Secret, error) {
	tok, fresh, err := r.token(ctx)
	if err != nil {
		return credential.Secret{}, err
	}
	v, err := r.get(ctx, tok, e)
	if !errors.Is(err, errTokenRefused) {
		return v, err
	}
	r.drop(tok)
	if !fresh {
		// A reused token may have ended early: one new token, one more read.
		if tok, _, err = r.token(ctx); err != nil {
			return credential.Secret{}, err
		}
		v, err = r.get(ctx, tok, e)
		if !errors.Is(err, errTokenRefused) {
			return v, err
		}
		r.drop(tok)
	}
	return credential.Secret{}, r.fail("refused", pauseName, false, "Key Vault does not accept the token: check tenant_id, client_id and the name of the vault (HTTP 401)")
}

func (r *AzureReader) paused(name string) error {
	if r.noPause {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if p := r.vault; now.Before(p.until) {
		return p.err
	}
	if p := r.names[name]; now.Before(p.until) {
		return p.err
	}
	return nil
}

// after keeps the pause and the status of name.
func (r *AzureReader) after(name string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	st := r.status[name]
	if err == nil {
		st.LastSuccess = now
		r.status[name] = st
		return
	}
	st.LastError, st.ErrorClass = now, ErrorClass(err)
	r.status[name] = st
	var e *Error
	if r.noPause || !errors.As(err, &e) || e.wait == 0 {
		return
	}
	p := pause{until: now.Add(e.wait), err: err}
	if e.all {
		r.vault = p
	} else {
		r.names[name] = p
	}
}

// Status returns the status of each name read so far, and whether the sign-in
// count is kept in memory.
func (r *AzureReader) Status() (map[string]NameStatus, bool) {
	memory := false
	if r.lim != nil {
		memory, _ = r.lim.counting()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]NameStatus, len(r.status))
	for k, v := range r.status {
		out[k] = v
	}
	return out, memory
}

// token returns a token that may still be used, or gets a new one. fresh:
// from this call.
func (r *AzureReader) token(ctx context.Context) (credential.Secret, bool, error) {
	if t, ok := r.current(); ok {
		return t, false, nil
	}
	r.signMu.Lock()
	defer r.signMu.Unlock()
	if t, ok := r.current(); ok {
		return t, false, nil
	}
	var (
		tok  credential.Secret
		life time.Duration
		err  error
	)
	if r.a.Auth == AuthManagedIdentity {
		tok, life, err = r.fromIdentityService(ctx)
	} else {
		tok, life, err = r.fromEntra(ctx)
	}
	if err != nil {
		return credential.Secret{}, true, err
	}
	now := r.now()
	life = min(life, longToken)
	until := now.Add(life - tokenEarly)
	if life <= tokenEarly {
		until = now.Add(life / 2) // a short token is used for half its life
	}
	r.mu.Lock()
	r.tok = &azureToken{v: tok, until: until}
	r.last.TokenTTL = life
	r.mu.Unlock()
	return tok, true, nil
}

func (r *AzureReader) current() (credential.Secret, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tok != nil && r.now().Before(r.tok.until) {
		return r.tok.v, true
	}
	r.tok = nil
	return credential.Secret{}, false
}

// drop forgets tok if it is the current token.
func (r *AzureReader) drop(tok credential.Secret) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tok != nil && r.tok.v.Reveal() == tok.Reveal() {
		r.tok = nil
	}
}

// Close forgets the token. The reader is not used afterwards.
func (r *AzureReader) Close() {
	r.mu.Lock()
	r.tok = nil
	r.mu.Unlock()
	r.hc.CloseIdleConnections()
	r.imdsc.CloseIdleConnections()
}

// tokenAnswer is the answer of Entra and of the identity service. expires_in
// is a number from Entra and a text from the identity service.
type tokenAnswer struct {
	AccessToken string          `json:"access_token"`
	ExpiresIn   json.RawMessage `json:"expires_in"`
	Error       string          `json:"error"`
}

func (a *tokenAnswer) lifetime() (time.Duration, bool) {
	n, err := strconv.ParseInt(strings.Trim(string(a.ExpiresIn), `"`), 10, 64)
	if err != nil || n <= 0 || n > 1<<31 {
		return 0, false
	}
	return time.Duration(n) * time.Second, true
}

// oauthCode keeps only a short OAuth code of an answer, such as
// invalid_client; Entra's descriptions are never repeated.
var oauthCode = regexp.MustCompile(`^[a-z_]{1,64}$`)

func (a *tokenAnswer) code() string {
	if oauthCode.MatchString(a.Error) {
		return a.Error
	}
	return "none"
}

// parseToken reads a token answer with status 200.
func parseToken(answer []byte) (credential.Secret, time.Duration, bool) {
	var a tokenAnswer
	if err := json.Unmarshal(answer, &a); err != nil || a.AccessToken == "" {
		return credential.Secret{}, 0, false
	}
	life, ok := a.lifetime()
	if !ok {
		return credential.Secret{}, 0, false
	}
	tok := credential.NewSecret(a.AccessToken)
	a.AccessToken = ""
	return tok, life, true
}

// fromIdentityService asks the machine's identity service for a token. It is
// retried while the service is not ready, within the time of the credential.
// There is no secret, so there is no count of sign-ins.
func (r *AzureReader) fromIdentityService(ctx context.Context) (credential.Secret, time.Duration, error) {
	q := url.Values{"api-version": {imdsVersion}, "resource": {azureResource}}
	if r.a.ClientID != "" {
		q.Set("client_id", r.a.ClientID)
	}
	u := &url.URL{Scheme: "http", Host: r.imds, Path: "/metadata/identity/oauth2/token", RawQuery: q.Encode()}
	for try := 0; ; try++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return credential.Secret{}, 0, errors.New("request could not be made")
		}
		req.Header.Set("Metadata", "true")
		resp, answer, err := r.send(r.imdsc, req) //nolint:bodyclose // send closes it
		if err != nil {
			return credential.Secret{}, 0, r.fail("sign-in", pauseVault, true, "the machine's identity service cannot be reached: is this an Azure machine with a managed identity?")
		}
		c := resp.StatusCode
		switch {
		case c == http.StatusOK:
			tok, life, ok := parseToken(answer)
			clear(answer)
			if !ok {
				return credential.Secret{}, 0, r.fail("sign-in", pauseVault, true, "unexpected answer of the machine's identity service, HTTP 200")
			}
			return tok, life, nil
		case c == http.StatusNotFound || c == http.StatusGone || c == http.StatusTooManyRequests || c >= 500:
			d := time.Duration(1<<try) * time.Second
			if dl, ok := ctx.Deadline(); try < imdsRetries && (!ok || r.now().Add(d).Before(dl)) && r.sleep(ctx, d) == nil {
				continue
			}
			return credential.Secret{}, 0, r.fail("sign-in", pauseVault, true, "the machine's identity service is not ready (HTTP %d)", c)
		case c == http.StatusBadRequest:
			return credential.Secret{}, 0, r.fail("sign-in", pauseVault, true, "the machine has no managed identity, or client_id is not one of its identities (HTTP 400)")
		case redirect.Is(resp):
			return credential.Secret{}, 0, r.fail("redirect", pauseVault, true, "the machine's identity service sent us to another address, which the collector does not follow")
		default:
			return credential.Secret{}, 0, r.fail("sign-in", pauseVault, true, "unexpected answer of the machine's identity service, HTTP %d", c)
		}
	}
}

// marks returns the marks of the client secret and of the setup.
func (r *AzureReader) marks(key, secret credential.Secret) marks {
	var m marks
	if key.Empty() {
		return m
	}
	mac := hmac.New(sha256.New, []byte(key.Reveal()))
	mac.Write([]byte("client_secret\x00" + secret.Reveal()))
	copy(m.value[:], mac.Sum(nil))
	mac = hmac.New(sha256.New, []byte(key.Reveal()))
	mac.Write([]byte(strings.Join([]string{"azure", r.a.TenantID, r.a.ClientID, r.a.Vault}, "\x00")))
	copy(m.setup[:], mac.Sum(nil))
	return m
}

// fromEntra signs in with the client secret, within the limit of the count
// file, as the HashiCorp reader does.
func (r *AzureReader) fromEntra(ctx context.Context) (credential.Secret, time.Duration, error) {
	secret, err := r.own(ctx, credential.RefVaultClientSecret)
	if err != nil {
		return credential.Secret{}, 0, fmt.Errorf("vault %s: the sign-in secret %s cannot be read: %w", r.host, credential.RefVaultClientSecret, notNotFound(err))
	}
	if secret.Empty() {
		return credential.Secret{}, 0, fmt.Errorf("vault %s: the sign-in secret %s is empty", r.host, credential.RefVaultClientSecret)
	}
	key, err := r.own(ctx, credential.RefSignInMarkKey)
	if err != nil && !errors.Is(err, credential.ErrNotFound) {
		return credential.Secret{}, 0, fmt.Errorf("vault %s: %w", r.host, notNotFound(err))
	}
	a, err := r.lim.begin(ctx, r.marks(key, secret))
	if err != nil {
		e := r.fail("sign-in", 0, true, "%s", err)
		e.cause = err
		return credential.Secret{}, 0, e
	}
	form := url.Values{
		"grant_type": {"client_credentials"}, "client_id": {r.a.ClientID},
		"client_secret": {secret.Reveal()}, "scope": {azureScope},
	}
	body := []byte(form.Encode())
	gate := &gatedBody{data: body}
	trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { gate.open(a.count()) }}
	u := &url.URL{Scheme: "https", Host: r.login, Path: "/" + r.a.TenantID + "/oauth2/v2.0/token"}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodPost, u.String(), gate)
	if err != nil {
		a.finish(refused)
		clear(body)
		return credential.Secret{}, 0, errors.New("request could not be made")
	}
	req.ContentLength = int64(len(body))
	req.GetBody = nil // never sent twice
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, answer, err := r.send(r.hc, req) //nolint:bodyclose // send closes it
	clear(body)
	if !a.sent {
		a.finish(refused)
		if a.err != nil {
			return credential.Secret{}, 0, fmt.Errorf("vault %s: %w: nothing was tried", r.host, a.err)
		}
		if err != nil {
			return credential.Secret{}, 0, connErrorAt(r.login, err)
		}
		return credential.Secret{}, 0, r.fail("sign-in", pauseVault, true, "the sign-in was not sent")
	}
	if err != nil {
		a.finish(refused)
		return credential.Secret{}, 0, r.fail("sign-in", 0, true, "no answer to the sign-in at %s; %s", r.login, r.next(a))
	}
	o, tok, life, msg := r.entraAnswer(resp, answer)
	a.finish(o)
	clear(answer)
	if o != succeeded {
		return credential.Secret{}, 0, r.fail("sign-in", 0, true, "%s; %s", msg, r.next(a))
	}
	r.seen(r.login, resp)
	return tok, life, nil
}

// next is the end of a message after a refused sign-in.
func (r *AzureReader) next(a *attempt) string {
	now := a.l.clock.now()
	w := memoryWait
	if !a.mem {
		w = max(a.st.wait(a.mk, false, now), 0)
	}
	return "next try at " + now.wall.Add(w).Local().Format("15:04")
}

// entraAnswer reads Entra's answer to a sign-in.
func (r *AzureReader) entraAnswer(resp *http.Response, answer []byte) (outcome, credential.Secret, time.Duration, string) {
	var a tokenAnswer
	_ = json.Unmarshal(answer, &a)
	switch c := resp.StatusCode; {
	case c == http.StatusOK:
		tok, life, ok := parseToken(answer)
		if !ok {
			return refused, credential.Secret{}, 0, "unexpected answer to the sign-in, HTTP 200"
		}
		return succeeded, tok, life, ""
	case c == http.StatusBadRequest || c == http.StatusUnauthorized:
		return refused, credential.Secret{}, 0, fmt.Sprintf("sign-in refused (HTTP %d, error %s): client secret wrong or expired, or tenant_id or client_id wrong", c, a.code())
	case c == http.StatusTooManyRequests:
		return refused, credential.Secret{}, 0, "too many requests (HTTP 429)"
	case c >= 500:
		return server, credential.Secret{}, 0, fmt.Sprintf("Entra is not available (HTTP %d)", c)
	case redirect.Is(resp):
		return refused, credential.Secret{}, 0, "Entra sent us to another address, which the collector does not follow"
	default:
		return refused, credential.Secret{}, 0, fmt.Sprintf("unexpected answer to the sign-in, HTTP %d, error %s", c, a.code())
	}
}

// get reads the newest version of the secret of e with tok.
func (r *AzureReader) get(ctx context.Context, tok credential.Secret, e Entry) (credential.Secret, error) {
	if !azureSecret.MatchString(e.Secret) {
		return credential.Secret{}, r.fail("setup", 0, false, "the name of the secret is not valid")
	}
	u := &url.URL{Scheme: "https", Host: r.host, Path: "/secrets/" + e.Secret, RawQuery: "api-version=" + azureAPI}
	for try := 0; ; try++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return credential.Secret{}, errors.New("request could not be made")
		}
		req.Header.Set("Authorization", "Bearer "+tok.Reveal())
		req.Header.Set("Accept", "application/json")
		resp, answer, err := r.send(r.hc, req) //nolint:bodyclose // send closes it
		if err != nil {
			return credential.Secret{}, connErrorAt(r.host, err)
		}
		c := resp.StatusCode
		switch {
		case c == http.StatusOK:
			r.seen(r.host, resp)
			v, err := r.value(answer)
			clear(answer)
			return v, err
		case c == http.StatusUnauthorized:
			return credential.Secret{}, errTokenRefused
		case c == http.StatusForbidden:
			return credential.Secret{}, r.fail("refused", pauseName, false, "the secret is disabled or not allowed: the identity needs the role Key Vault Secrets User, and the vault's firewall must let this collector in (HTTP 403)")
		case c == http.StatusNotFound:
			return credential.Secret{}, r.fail("not-found", pauseName, false, "no secret of this name in the vault, or it was deleted (HTTP 404)")
		case redirect.Is(resp):
			return credential.Secret{}, r.fail("redirect", pauseVault, true, "Key Vault sent us to another address, which the collector does not follow")
		case c == http.StatusTooManyRequests:
			if try < 3 {
				d := retryAfter(resp, time.Duration(1<<try)*time.Second)
				if dl, ok := ctx.Deadline(); (!ok || r.now().Add(d).Before(dl)) && r.sleep(ctx, d) == nil {
					continue
				}
			}
			return credential.Secret{}, r.fail("server", pauseVault, true, "too many requests (HTTP 429)")
		case c >= 500:
			if try < 2 && r.sleep(ctx, time.Duration(try+1)*time.Second) == nil {
				continue
			}
			return credential.Secret{}, r.fail("server", pauseVault, true, "Key Vault is not available (HTTP %d)", c)
		default:
			return credential.Secret{}, r.fail("answer", pauseName, false, "unexpected answer, HTTP %d", c)
		}
	}
}

// certTypes are content types of a secret that belongs to a certificate.
var certTypes = []string{"application/x-pkcs12", "application/x-pem-file"}

// value takes the value out of Key Vault's answer.
func (r *AzureReader) value(answer []byte) (credential.Secret, error) {
	var a struct {
		Value       *string `json:"value"`
		ContentType string  `json:"contentType"`
		Kid         string  `json:"kid"`
		Managed     bool    `json:"managed"`
		Attributes  struct {
			Enabled *bool `json:"enabled"`
		} `json:"attributes"`
	}
	if err := json.Unmarshal(answer, &a); err != nil || a.Value == nil {
		return credential.Secret{}, r.fail("answer", pauseName, false, "unexpected answer, HTTP 200")
	}
	s := strings.TrimRight(*a.Value, "\r\n")
	a.Value = nil
	switch {
	case a.Managed || a.Kid != "" || slices.Contains(certTypes, strings.ToLower(strings.TrimSpace(a.ContentType))):
		return credential.Secret{}, r.fail("value", pauseName, false, "the secret belongs to a certificate, which the collector does not use")
	case a.Attributes.Enabled != nil && !*a.Attributes.Enabled:
		return credential.Secret{}, r.fail("value", pauseName, false, "the secret is disabled")
	case s == "":
		return credential.Secret{}, r.fail("value", pauseName, false, "the secret is empty")
	case len(s) > maxValue:
		return credential.Secret{}, r.fail("value", pauseName, false, "the value is larger than %d KiB", maxValue>>10)
	case privateKey(s):
		return credential.Secret{}, r.fail("value", pauseName, false, "the value holds a private key, which the collector does not use")
	}
	return credential.NewSecret(s), nil
}

// send sends req with hc and reads at most maxAnswer bytes of the answer.
func (r *AzureReader) send(hc *http.Client, req *http.Request) (*http.Response, []byte, error) {
	resp, err := hc.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return nil, nil, err
	}
	if len(b) > maxAnswer {
		clear(b)
		return resp, nil, r.fail("answer", pauseName, false, "the answer is larger than %d KiB", maxAnswer>>10)
	}
	return resp, b, nil
}

// seen keeps the issuer of the certificate that host showed.
func (r *AzureReader) seen(host string, resp *http.Response) {
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		return
	}
	n := issuerName(resp.TLS)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.issuer[host] = n
	if host == r.login || r.last.Issuer == "" {
		r.last.Issuer = n
	}
}

// Issuers returns, per host, the issuer of the certificate it showed last.
func (r *AzureReader) Issuers() map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]string, len(r.issuer))
	for k, v := range r.issuer {
		out[k] = v
	}
	return out
}

// LastSignIn is what the last sign-in showed.
func (r *AzureReader) LastSignIn() SignInInfo {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last
}

// SignIn gets a token, or keeps one that may still be used, for credential
// check.
func (r *AzureReader) SignIn(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, credentialTime)
	defer cancel()
	_, _, err := r.token(ctx)
	return err
}

// ReadVersion is Read; Key Vault versions are not numbers, so it is 0.
func (r *AzureReader) ReadVersion(ctx context.Context, name string, e Entry) (credential.Secret, int, error) {
	v, err := r.Read(ctx, name, e)
	return v, 0, err
}

// ErrNoRights is the answer of the check of rights: Azure Key Vault has no
// call that shows what a token may do.
var ErrNoRights = errors.New("there is no call in Azure Key Vault that shows the rights of a token: give the identity only the role Key Vault Secrets User, on a vault of its own")

// Capabilities implements the check of rights, which Azure cannot answer.
func (r *AzureReader) Capabilities(context.Context, []string) (map[string][]string, error) {
	return nil, ErrNoRights
}
