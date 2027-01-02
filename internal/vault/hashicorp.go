package vault

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/uvamai/meiscope-collector/internal/cabundle"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/redirect"
)

// Limits of the HashiCorp Vault and OpenBao client.
const (
	requestTime    = 10 * time.Second // per request
	credentialTime = 20 * time.Second // per credential, retries included
	maxAnswer      = 1 << 20
	maxHeader      = 64 << 10
	maxValue       = 64 << 10
	tokenReuse     = 5 * time.Minute
	tokenMargin    = 30 * time.Second
	revokeTime     = 2 * time.Second
	pauseVault     = 15 * time.Second // after no connection, a redirect or an overloaded vault
	pauseName      = 60 * time.Second // after a refused read of one name
	longToken      = time.Hour
)

// OwnFunc reads one of the collector's own secrets from the credential file.
type OwnFunc func(ctx context.Context, ref string) (credential.Secret, error)

// Options of a reader.
type Options struct {
	// StateDir holds the count file of sign-ins.
	StateDir string
	// Service: the collector's service, which counts in memory when the
	// count file cannot be used; a command does not sign in then.
	Service bool
	// Own reads the secret id and the key of the marks.
	Own OwnFunc
	// Note writes a line to the log. Never a value, token, role id or path.
	Note func(string)
	// ProxyBase is the collector's transport with its proxy settings, for
	// "proxy": "collector". Its TLS settings are not used.
	ProxyBase *http.Transport
	// NoPause: every read asks the vault (credential check).
	NoPause bool
}

// HashiCorpReader reads credentials from a HashiCorp Vault or OpenBao with an
// AppRole. It signs in with the secret id from the credential file, keeps the
// token in memory only, never renews it and revokes it when it is replaced.
type HashiCorpReader struct {
	h       HashiCorp
	host    string
	hc      *http.Client
	own     OwnFunc
	note    func(string)
	lim     *limiter
	noPause bool
	now     func() time.Time
	sleep   func(context.Context, time.Duration) error
	health  time.Duration

	signMu sync.Mutex // one sign-in at a time
	mu     sync.Mutex
	tok    *vaultToken
	vault  pause
	names  map[string]pause
	status map[string]NameStatus
	watch  bool
	closed chan struct{}
	done   bool
	last   SignInInfo
}

type vaultToken struct {
	v     credential.Secret
	until time.Time
	timer *time.Timer
}

type pause struct {
	until time.Time
	err   error
}

// NameStatus is what /status shows of one name.
type NameStatus struct {
	LastSuccess time.Time
	LastError   time.Time
	ErrorClass  string
}

// SignInInfo is what the last sign-in showed, for credential check.
type SignInInfo struct {
	Issuer   string        // of the vault's certificate
	TokenTTL time.Duration // as the vault gave it
}

// NewHashiCorp returns the reader for c, which has a HashiCorp section.
func NewHashiCorp(c *Config, o Options) (*HashiCorpReader, error) {
	if c.HashiCorp == nil {
		return nil, errors.New("not a HashiCorp Vault or OpenBao setup")
	}
	if o.Own == nil {
		return nil, errors.New("the reader needs the credential file")
	}
	h := *c.HashiCorp
	u, err := url.Parse(h.Address)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("hashicorp: address: want https://host:port")
	}
	t, err := vaultTransport(h.Connection, o.ProxyBase)
	if err != nil {
		return nil, err
	}
	r := &HashiCorpReader{
		h: h, host: u.Host, own: o.Own, note: o.Note, noPause: o.NoPause,
		hc:  &http.Client{Transport: t, CheckRedirect: redirect.Refuse, Timeout: requestTime},
		lim: &limiter{store: &fileStore{dir: o.StateDir}, clock: systemClock{}, service: o.Service, note: o.Note},
		now: time.Now, sleep: sleepCtx, health: healthEvery,
		names: map[string]pause{}, status: map[string]NameStatus{}, closed: make(chan struct{}),
	}
	return r, nil
}

// vaultTransport speaks HTTP/1.1 over verified TLS 1.2 or newer, to the
// vault's own CA when the setup has one and to the system's roots otherwise.
// MEISCOPE_CA_BUNDLE is not used. Both kinds of vault use it.
func vaultTransport(h Connection, base *http.Transport) (*http.Transport, error) {
	var t *http.Transport
	switch h.Proxy {
	case ProxyDirect:
		t = &http.Transport{} // Proxy nil: HTTPS_PROXY is not used
	case ProxyCollector:
		if base == nil {
			return nil, errors.New("proxy collector: the collector's proxy settings are missing")
		}
		t = base.Clone()
	default:
		return nil, errors.New("proxy: want direct or collector")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	if h.CAPEM != "" {
		if err := cabundle.Check([]byte(h.CAPEM)); err != nil {
			return nil, fmt.Errorf("the vault's CA: %w", err)
		}
		pool := x509.NewCertPool() // replaces the system's roots
		if !pool.AppendCertsFromPEM([]byte(h.CAPEM)) {
			return nil, errors.New("the vault's CA: no certificate")
		}
		cfg.RootCAs = pool
	}
	t.TLSClientConfig = cfg
	t.DialContext = (&net.Dialer{Timeout: requestTime, KeepAlive: 30 * time.Second}).DialContext
	t.DialTLSContext = nil
	t.ForceAttemptHTTP2 = false
	t.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	p := new(http.Protocols)
	p.SetHTTP1(true)
	t.Protocols = p
	t.DisableCompression = true
	t.MaxResponseHeaderBytes = maxHeader
	t.TLSHandshakeTimeout = requestTime
	t.ResponseHeaderTimeout = requestTime
	t.IdleConnTimeout = 30 * time.Second
	t.MaxIdleConnsPerHost = 2
	return t, nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Error is a failure of the vault. Its text has our own words, the vault's
// host and an HTTP number, never a value, token, role id, path or text from
// the vault's answer.
type Error struct {
	msg   string
	class string
	wait  time.Duration // pause after it
	all   bool          // the pause is for the whole vault, not one name
	cause error         // ErrSignInWait or a count file error, never the vault's text
}

func (e *Error) Error() string { return e.msg }

// Unwrap lets errors.Is find ErrSignInWait.
func (e *Error) Unwrap() error { return e.cause }

// Class is a short word for /status: connection, tls, redirect, server,
// sign-in, refused, not-found, value, answer.
func (e *Error) Class() string { return e.class }

func (r *HashiCorpReader) fail(class string, wait time.Duration, all bool, format string, a ...any) *Error {
	return failAt(r.host, class, wait, all, format, a...)
}

// failAt is an Error of the vault at host.
func failAt(host, class string, wait time.Duration, all bool, format string, a ...any) *Error {
	return &Error{msg: fmt.Sprintf("vault %s: ", host) + fmt.Sprintf(format, a...), class: class, wait: wait, all: all}
}

// Read implements Reader.
func (r *HashiCorpReader) Read(ctx context.Context, name string, e Entry) (credential.Secret, error) {
	v, _, err := r.read(ctx, name, e)
	return v, err
}

// read returns the value and, for KV version 2, its version.
func (r *HashiCorpReader) read(ctx context.Context, name string, e Entry) (credential.Secret, int, error) {
	if err := r.paused(name); err != nil {
		return credential.Secret{}, 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, credentialTime)
	defer cancel()
	v, version, err := r.readOnce(ctx, e)
	r.after(name, err)
	return v, version, err
}

func (r *HashiCorpReader) readOnce(ctx context.Context, e Entry) (credential.Secret, int, error) {
	tok, fresh, err := r.token(ctx)
	if err != nil {
		return credential.Secret{}, 0, err
	}
	v, version, err := r.get(ctx, tok, e)
	if !errors.Is(err, errTokenRefused) {
		return v, version, err
	}
	r.drop(tok)
	if !fresh {
		// A token that was reused may have been revoked: one new sign-in,
		// one more read.
		if tok, _, err = r.token(ctx); err != nil {
			return credential.Secret{}, 0, err
		}
		v, version, err = r.get(ctx, tok, e)
		if !errors.Is(err, errTokenRefused) {
			return v, version, err
		}
		r.drop(tok)
	}
	return credential.Secret{}, 0, r.fail("refused", pauseName, false, "the vault does not allow this, or the path does not exist (HTTP 403)")
}

var errTokenRefused = errors.New("token refused")

func (r *HashiCorpReader) paused(name string) error {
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
func (r *HashiCorpReader) after(name string, err error) {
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

// ErrorClass is the class of err for /status.
func ErrorClass(err error) string {
	var e *Error
	switch {
	case err == nil:
		return ""
	case errors.As(err, &e):
		return e.class
	case errors.Is(err, ErrSignInWait):
		return "sign-in"
	}
	return "setup"
}

// Status returns the status of each name read so far, and whether the sign-in
// count is kept in memory.
func (r *HashiCorpReader) Status() (map[string]NameStatus, bool) {
	memory, _ := r.lim.counting()
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]NameStatus, len(r.status))
	for k, v := range r.status {
		out[k] = v
	}
	return out, memory
}

// token returns a token that may be reused, or signs in. fresh: from this
// sign-in.
func (r *HashiCorpReader) token(ctx context.Context) (credential.Secret, bool, error) {
	if t, ok := r.current(); ok {
		return t, false, nil
	}
	r.signMu.Lock()
	defer r.signMu.Unlock()
	if t, ok := r.current(); ok {
		return t, false, nil
	}
	t, err := r.signIn(ctx)
	return t, true, err
}

func (r *HashiCorpReader) current() (credential.Secret, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tok != nil && r.now().Before(r.tok.until) {
		return r.tok.v, true
	}
	if r.tok != nil {
		r.replace(nil)
	}
	return credential.Secret{}, false
}

// replace puts t in place of the token, which is revoked. Called with mu.
func (r *HashiCorpReader) replace(t *vaultToken) {
	old := r.tok
	r.tok = t
	if old == nil {
		return
	}
	if old.timer != nil {
		old.timer.Stop()
	}
	go r.revoke(old.v)
}

// drop forgets tok if it is the current token, and revokes it.
func (r *HashiCorpReader) drop(tok credential.Secret) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tok != nil && r.tok.v.Reveal() == tok.Reveal() {
		r.replace(nil)
	}
}

// revoke ends a token at the vault, best effort, in at most revokeTime.
func (r *HashiCorpReader) revoke(tok credential.Secret) {
	ctx, cancel := context.WithTimeout(context.Background(), revokeTime)
	defer cancel()
	resp, _, err := r.do(ctx, http.MethodPost, "/v1/auth/token/revoke-self", "", &tok, nil, true) //nolint:bodyclose // do closes it
	if err == nil {
		_ = resp
	}
}

// Close revokes the token. The reader is not used afterwards.
func (r *HashiCorpReader) Close() {
	r.mu.Lock()
	if !r.done {
		r.done = true
		close(r.closed)
	}
	old := r.tok
	r.tok = nil
	r.mu.Unlock()
	if old != nil {
		if old.timer != nil {
			old.timer.Stop()
		}
		r.revoke(old.v)
	}
	r.hc.CloseIdleConnections()
}

// marks returns the marks of the secret id and of the setup.
func (r *HashiCorpReader) marks(key, secret credential.Secret) marks {
	var m marks
	if key.Empty() {
		return m // without a key every value counts as the same one
	}
	mac := hmac.New(sha256.New, []byte(key.Reveal()))
	mac.Write([]byte("secret_id\x00" + secret.Reveal()))
	copy(m.value[:], mac.Sum(nil))
	mac = hmac.New(sha256.New, []byte(key.Reveal()))
	mac.Write([]byte(strings.Join([]string{"setup", r.h.Address, r.h.Namespace, r.h.AuthMount, r.h.RoleID}, "\x00")))
	copy(m.setup[:], mac.Sum(nil))
	return m
}

// signIn signs in with the AppRole, within the limit of the count file.
func (r *HashiCorpReader) signIn(ctx context.Context) (credential.Secret, error) {
	secret, err := r.own(ctx, credential.RefVaultSecretID)
	if err != nil {
		return credential.Secret{}, fmt.Errorf("vault %s: the sign-in secret %s cannot be read: %w", r.host, credential.RefVaultSecretID, notNotFound(err))
	}
	if secret.Empty() {
		return credential.Secret{}, fmt.Errorf("vault %s: the sign-in secret %s is empty", r.host, credential.RefVaultSecretID)
	}
	key, err := r.own(ctx, credential.RefSignInMarkKey)
	if err != nil && !errors.Is(err, credential.ErrNotFound) {
		return credential.Secret{}, fmt.Errorf("vault %s: %w", r.host, notNotFound(err))
	}
	a, err := r.lim.begin(ctx, r.marks(key, secret))
	if err != nil {
		e := r.fail("sign-in", 0, true, "%s", err)
		e.cause = err
		return credential.Secret{}, e
	}
	body, err := json.Marshal(map[string]string{"role_id": r.h.RoleID, "secret_id": secret.Reveal()})
	if err != nil {
		a.finish(refused)
		return credential.Secret{}, err
	}
	gate := &gatedBody{data: body}
	trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { gate.open(a.count()) }}
	resp, answer, err := r.do(httptrace.WithClientTrace(ctx, trace), http.MethodPost, "/v1/auth/"+escapePath(r.h.AuthMount)+"/login", "", nil, gate, true) //nolint:bodyclose // do closes it
	clear(body)
	if !a.sent {
		a.finish(refused)
		if a.err != nil {
			return credential.Secret{}, fmt.Errorf("vault %s: %w: nothing was tried", r.host, a.err)
		}
		if err != nil {
			return credential.Secret{}, r.connError(err)
		}
		return credential.Secret{}, r.fail("sign-in", pauseVault, true, "the sign-in was not sent")
	}
	if err != nil {
		a.finish(refused)
		return credential.Secret{}, r.fail("sign-in", 0, true, "no answer to the sign-in; %s", r.next(a))
	}
	o, tok, ttl, msg := r.signInAnswer(resp, answer)
	a.finish(o)
	clear(answer)
	if o != succeeded {
		if o == server {
			r.watchHealth()
		}
		return credential.Secret{}, r.fail("sign-in", 0, true, "%s; %s", msg, r.next(a))
	}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		r.mu.Lock()
		r.last = SignInInfo{Issuer: issuerName(resp.TLS), TokenTTL: ttl}
		r.mu.Unlock()
	}
	until := r.now().Add(min(tokenReuse, ttl-tokenMargin))
	t := &vaultToken{v: tok}
	t.until = until
	t.timer = time.AfterFunc(max(until.Sub(r.now()), 0), func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.tok == t {
			r.replace(nil)
		}
	})
	r.mu.Lock()
	r.replace(t)
	r.mu.Unlock()
	return tok, nil
}

// next is the end of a message after a refused sign-in.
func (r *HashiCorpReader) next(a *attempt) string {
	now := a.l.clock.now()
	w := memoryWait
	if !a.mem {
		w = max(a.st.wait(a.mk, false, now), 0)
	}
	return "next try at " + now.wall.Add(w).Local().Format("15:04")
}

// signInAnswer reads the vault's answer to a sign-in.
func (r *HashiCorpReader) signInAnswer(resp *http.Response, answer []byte) (outcome, credential.Secret, time.Duration, string) {
	switch c := resp.StatusCode; {
	case c == http.StatusOK:
	case c == http.StatusBadRequest:
		return refused, credential.Secret{}, 0, "sign-in refused: secret id wrong, expired or destroyed, or this address is not allowed"
	case c == http.StatusForbidden:
		return forbidden, credential.Secret{}, 0, "refused: the role may be locked for up to 15 minutes, or auth_mount or namespace is wrong"
	case c == http.StatusServiceUnavailable || c == http.StatusInternalServerError || c == http.StatusPreconditionFailed:
		return server, credential.Secret{}, 0, fmt.Sprintf("sealed, in maintenance or overloaded (HTTP %d)", c)
	case c == http.StatusTooManyRequests:
		return refused, credential.Secret{}, 0, "too many requests (HTTP 429)"
	case redirect.Is(resp):
		return refused, credential.Secret{}, 0, redirectText
	default:
		return refused, credential.Secret{}, 0, fmt.Sprintf("unexpected answer to the sign-in, HTTP %d", c)
	}
	var a struct {
		Auth *struct {
			ClientToken   string   `json:"client_token"`
			LeaseDuration int64    `json:"lease_duration"`
			Policies      []string `json:"policies"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(answer, &a); err != nil || a.Auth == nil || a.Auth.ClientToken == "" || a.Auth.LeaseDuration < 0 {
		return refused, credential.Secret{}, 0, "unexpected answer to the sign-in, HTTP 200"
	}
	ttl := time.Duration(a.Auth.LeaseDuration) * time.Second
	if a.Auth.LeaseDuration == 0 || a.Auth.LeaseDuration > int64(longToken/time.Second) || hasRoot(a.Auth.Policies) {
		ttl = min(ttl, longToken)
		if a.Auth.LeaseDuration == 0 {
			ttl = longToken
		}
		r.say("the vault's token for this collector has the root policy or lives longer than an hour: give the role a policy that only reads the listed secrets, and token_ttl 5m")
	}
	tok := credential.NewSecret(a.Auth.ClientToken)
	a.Auth.ClientToken = ""
	return succeeded, tok, ttl, ""
}

func hasRoot(p []string) bool {
	for _, s := range p {
		if s == "root" {
			return true
		}
	}
	return false
}

func (r *HashiCorpReader) say(s string) {
	if r.note != nil {
		r.note(fmt.Sprintf("vault %s: %s", r.host, s))
	}
}

const redirectText = "the vault sent us to another node: the cluster has no active node at the moment, or request forwarding is off. If this stays, switch on request forwarding or use the address of the active node"

// watchHealth asks sys/health every r.health after a sign-in answered with
// 500 or 503. Two ready answers in a row allow the next sign-in at once,
// within the cap. It can only bring the next try forward.
func (r *HashiCorpReader) watchHealth() {
	r.mu.Lock()
	if r.watch || r.done {
		r.mu.Unlock()
		return
	}
	r.watch = true
	r.mu.Unlock()
	go func() {
		defer func() {
			r.mu.Lock()
			r.watch = false
			r.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), retryEvery)
		defer cancel()
		go func() {
			select {
			case <-r.closed:
				cancel()
			case <-ctx.Done():
			}
		}()
		ready := 0
		for ready < 2 {
			if r.sleep(ctx, r.health) != nil {
				return
			}
			if r.healthy(ctx) {
				ready++
			} else {
				ready = 0
			}
		}
		r.lim.early.Store(true)
	}()
}

// healthy asks sys/health without a namespace and without a token: 200 means
// ready, also from a standby that passes sign-ins on.
func (r *HashiCorpReader) healthy(ctx context.Context) bool {
	resp, _, err := r.do(ctx, http.MethodGet, "/v1/sys/health", "standbyok=true&perfstandbyok=true", nil, nil, false) //nolint:bodyclose // do closes it
	return err == nil && resp.StatusCode == http.StatusOK
}

// get reads entry e with token tok.
func (r *HashiCorpReader) get(ctx context.Context, tok credential.Secret, e Entry) (credential.Secret, int, error) {
	path := secretPath(e)
	for try := 0; ; try++ {
		resp, answer, err := r.do(ctx, http.MethodGet, path, "", &tok, nil, true) //nolint:bodyclose // do closes it
		if err != nil {
			return credential.Secret{}, 0, r.connError(err)
		}
		c := resp.StatusCode
		switch {
		case c == http.StatusOK:
			v, version, err := r.value(answer, e)
			clear(answer)
			return v, version, err
		case c == http.StatusUnauthorized || c == http.StatusForbidden:
			return credential.Secret{}, 0, errTokenRefused
		case c == http.StatusNotFound:
			return credential.Secret{}, 0, r.fail("not-found", pauseName, false, "nothing stored there, or deleted; check mount, path and kv (HTTP 404)")
		case redirect.Is(resp):
			return credential.Secret{}, 0, r.fail("redirect", pauseVault, true, "%s", redirectText)
		case c == http.StatusServiceUnavailable || c == http.StatusPreconditionFailed:
			if try < 2 && r.sleep(ctx, time.Duration(try+1)*time.Second) == nil {
				continue
			}
			what := "sealed, in maintenance or overloaded"
			if c == http.StatusPreconditionFailed {
				what = "not yet in sync"
			}
			return credential.Secret{}, 0, r.fail("server", pauseVault, true, "%s (HTTP %d)", what, c)
		case c == http.StatusTooManyRequests:
			if try < 3 {
				d := retryAfter(resp, time.Duration(1<<try)*time.Second)
				if dl, ok := ctx.Deadline(); (!ok || r.now().Add(d).Before(dl)) && r.sleep(ctx, d) == nil {
					continue
				}
			}
			return credential.Secret{}, 0, r.fail("server", pauseVault, true, "too many requests (HTTP 429)")
		default:
			return credential.Secret{}, 0, r.fail("answer", pauseName, false, "unexpected answer, HTTP %d", c)
		}
	}
}

func retryAfter(resp *http.Response, d time.Duration) time.Duration {
	if s, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && s >= 0 && s <= 60 {
		return time.Duration(s) * time.Second
	}
	return d
}

// value takes the field out of the vault's answer.
func (r *HashiCorpReader) value(answer []byte, e Entry) (credential.Secret, int, error) {
	var outer struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(answer, &outer); err != nil || len(outer.Data) == 0 || outer.Data[0] != '{' {
		return credential.Secret{}, 0, r.fail("answer", pauseName, false, "unexpected answer, HTTP 200")
	}
	fields, version := outer.Data, 0
	if e.KV == 2 {
		var inner struct {
			Data     json.RawMessage `json:"data"`
			Metadata struct {
				Version int `json:"version"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal(outer.Data, &inner); err != nil || len(inner.Data) == 0 || inner.Data[0] != '{' {
			return credential.Secret{}, 0, r.fail("answer", pauseName, false, "unexpected answer, HTTP 200: is kv right?")
		}
		fields, version = inner.Data, inner.Metadata.Version
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(fields, &m); err != nil {
		return credential.Secret{}, 0, r.fail("answer", pauseName, false, "unexpected answer, HTTP 200")
	}
	raw, ok := m[e.Field]
	if !ok {
		return credential.Secret{}, 0, r.fail("value", pauseName, false, "the field is missing")
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return credential.Secret{}, 0, r.fail("value", pauseName, false, "the field is not text")
	}
	for k := range m {
		clear(m[k])
	}
	s = strings.TrimRight(s, "\r\n")
	switch {
	case s == "":
		return credential.Secret{}, 0, r.fail("value", pauseName, false, "the field is empty")
	case len(s) > maxValue:
		return credential.Secret{}, 0, r.fail("value", pauseName, false, "the value is larger than %d KiB", maxValue>>10)
	case privateKey(s):
		return credential.Secret{}, 0, r.fail("value", pauseName, false, "the value holds a private key, which the collector does not use")
	}
	return credential.NewSecret(s), version, nil
}

// privateKey reports whether s holds a PEM private key.
func privateKey(s string) bool {
	i := strings.Index(s, "-----BEGIN ")
	return i >= 0 && strings.Contains(s[i:], "PRIVATE KEY-----")
}

// secretPath is the API path of e. Every part was checked against a pattern and
// is escaped as well.
func secretPath(e Entry) string {
	p := "/v1/" + escapePath(e.Mount)
	if e.KV == 2 {
		p += "/data"
	}
	return p + "/" + escapePath(e.Path)
}

func escapePath(p string) string {
	parts := strings.Split(p, "/")
	for i, s := range parts {
		parts[i] = url.PathEscape(s)
	}
	return strings.Join(parts, "/")
}

// do sends one request and reads at most maxAnswer bytes of the answer. tok
// nil: without a token. withNS: with the namespace, if one is set.
func (r *HashiCorpReader) do(ctx context.Context, method, path, query string, tok *credential.Secret, body *gatedBody, withNS bool) (*http.Response, []byte, error) {
	// path is escaped already: RawPath keeps it as it is.
	plain, err := url.PathUnescape(path)
	if err != nil {
		return nil, nil, errors.New("request could not be made")
	}
	u := &url.URL{Scheme: "https", Host: r.host, Path: plain, RawPath: path, RawQuery: query}
	var rd io.Reader
	if body != nil {
		rd = body
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd)
	if err != nil {
		return nil, nil, errors.New("request could not be made")
	}
	if body != nil {
		req.ContentLength = int64(len(body.data))
		req.GetBody = nil // never sent twice
		req.Header.Set("Content-Type", "application/json")
	}
	if tok != nil {
		req.Header.Set("X-Vault-Token", tok.Reveal())
	}
	if withNS && r.h.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", r.h.Namespace)
	}
	req.Header.Set("X-Vault-Request", "true")
	resp, err := r.hc.Do(req)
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

// gatedBody gives the sign-in to the connection only after the try has been
// counted.
type gatedBody struct {
	mu   sync.Mutex
	data []byte
	err  error
	set  bool
	off  int
}

func (g *gatedBody) open(err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.err, g.set = err, true
}

func (g *gatedBody) Read(p []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.set {
		return 0, errors.New("the sign-in was not counted")
	}
	if g.err != nil {
		return 0, g.err
	}
	if g.off >= len(g.data) {
		return 0, io.EOF
	}
	n := copy(p, g.data[g.off:])
	g.off += n
	return n, nil
}

// connError describes an error of the connection without the URL.
func (r *HashiCorpReader) connError(err error) error { return connErrorAt(r.host, err) }

// connErrorAt is connError for the vault at host.
func connErrorAt(host string, err error) error {
	var own *Error
	if errors.As(err, &own) {
		return own
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var unknown x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var invalid x509.CertificateInvalidError
	var record tls.RecordHeaderError
	var dns *net.DNSError
	var verify *tls.CertificateVerificationError
	class, msg := "connection", "the connection failed"
	switch {
	case errors.As(err, &unknown):
		class, msg = "tls", "certificate not trusted: check ca_file"
	case errors.As(err, &hostErr):
		class, msg = "tls", "the certificate is not for this host name"
	case errors.As(err, &invalid):
		class, msg = "tls", "the certificate is not valid"
		if invalid.Reason == x509.Expired {
			msg = "the certificate has expired or is not valid yet"
		}
	case errors.As(err, &verify):
		class, msg = "tls", "the certificate could not be verified: check ca_file"
	case errors.As(err, &record) || strings.Contains(err.Error(), "HTTP response to HTTPS client"):
		class, msg = "tls", "the server does not answer with TLS: is it plain http?"
	case errors.Is(err, context.DeadlineExceeded) || isTimeout(err):
		msg = "no answer in time"
	case errors.As(err, &dns):
		msg = "the host name cannot be resolved"
	case strings.Contains(err.Error(), "connection refused"):
		msg = "connection refused"
	case strings.Contains(err.Error(), "tls:"):
		class, msg = "tls", "the TLS handshake failed"
	case strings.Contains(err.Error(), "proxy"):
		msg = "the connection through the proxy failed"
	}
	return failAt(host, class, pauseVault, true, "%s", msg)
}

func isTimeout(err error) bool {
	var t interface{ Timeout() bool }
	return errors.As(err, &t) && t.Timeout()
}

func issuerName(cs *tls.ConnectionState) string {
	c := cs.PeerCertificates[0]
	n := c.Issuer.CommonName
	if n == "" && len(c.Issuer.Organization) > 0 {
		n = c.Issuer.Organization[0]
	}
	if n == "" {
		n = "(no name)"
	}
	q := strconv.QuoteToASCII(n)
	return q[1 : len(q)-1]
}

// notNotFound keeps credential.ErrNotFound from passing: callers take it for
// "not configured".
func notNotFound(err error) error {
	if errors.Is(err, credential.ErrNotFound) {
		return errors.New("it is not in the credential file")
	}
	return err
}

// LastSignIn is what the last sign-in showed.
func (r *HashiCorpReader) LastSignIn() SignInInfo {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last
}

// SignIn signs in, or keeps a token that may still be used, for credential
// check.
func (r *HashiCorpReader) SignIn(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, credentialTime)
	defer cancel()
	_, _, err := r.token(ctx)
	return err
}

// ReadVersion is Read with the version of a KV version 2 value.
func (r *HashiCorpReader) ReadVersion(ctx context.Context, name string, e Entry) (credential.Secret, int, error) {
	return r.read(ctx, name, e)
}

// Capabilities asks the vault what the token may do on paths (API paths
// without /v1/), with sys/capabilities-self, which the default policy allows.
func (r *HashiCorpReader) Capabilities(ctx context.Context, paths []string) (map[string][]string, error) {
	ctx, cancel := context.WithTimeout(ctx, credentialTime)
	defer cancel()
	tok, _, err := r.token(ctx)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(map[string][]string{"paths": paths})
	if err != nil {
		return nil, err
	}
	resp, answer, err := r.do(ctx, http.MethodPost, "/v1/sys/capabilities-self", "", &tok, &gatedBody{data: body, set: true}, true) //nolint:bodyclose // do closes it
	if err != nil {
		return nil, r.connError(err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, r.fail("answer", 0, false, "sys/capabilities-self: HTTP %d", resp.StatusCode)
	}
	var a struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(answer, &a); err != nil || a.Data == nil {
		// Older servers answer without "data".
		if err := json.Unmarshal(answer, &a.Data); err != nil {
			return nil, r.fail("answer", 0, false, "sys/capabilities-self: unexpected answer")
		}
	}
	out := make(map[string][]string, len(paths))
	for _, p := range paths {
		var caps []string
		raw, ok := a.Data[p]
		if !ok || json.Unmarshal(raw, &caps) != nil {
			return nil, r.fail("answer", 0, false, "sys/capabilities-self: a path is missing in the answer")
		}
		out[p] = caps
	}
	return out, nil
}
