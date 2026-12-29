// Package egress builds the collector's outbound HTTP transport: HTTPS through a forward proxy with CONNECT, from explicit
// configuration or the standard environment variables, with an optional
// extra CA bundle (for a TLS-inspecting proxy or a private core CA).
//
// Proxy credentials come only from the credential source, just in time for
// each CONNECT, and are sent only in the CONNECT request's
// Proxy-Authorization header. A proxy URL that embeds user information is
// refused, because it would end up in logs and errors; error messages name
// the proxy by host only.
package egress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/uvamai/meiscope-collector/internal/cabundle"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/redirect"
)

// Config is the egress configuration (MEISCOPE_PROXY_URL,
// MEISCOPE_PROXY_CREDENTIAL, MEISCOPE_NO_PROXY, MEISCOPE_CA_BUNDLE).
type Config struct {
	// ProxyURL is an explicit http:// or https:// proxy; it wins over the
	// environment. Empty: HTTPS_PROXY / NO_PROXY from the environment.
	ProxyURL string
	// NoProxy lists hosts that bypass the explicit proxy (comma-separated,
	// as NO_PROXY).
	NoProxy string
	// CredentialRef names the proxy credential ("user:password", sent as
	// Basic) in the credential source; empty: no proxy authentication.
	CredentialRef string
	// CABundle is a PEM file of extra trusted roots, added to the system pool
	// (or used alone with Options.PinnedOnly).
	CABundle string
}

// LoadConfig reads the configuration through getenv.
func LoadConfig(getenv func(string) string) Config {
	return Config{
		ProxyURL:      strings.TrimSpace(getenv("MEISCOPE_PROXY_URL")),
		NoProxy:       strings.TrimSpace(getenv("MEISCOPE_NO_PROXY")),
		CredentialRef: strings.TrimSpace(getenv("MEISCOPE_PROXY_CREDENTIAL")),
		CABundle:      strings.TrimSpace(getenv("MEISCOPE_CA_BUNDLE")),
	}
}

// ErrProxyUserinfo refuses proxy URLs that embed credentials.
var ErrProxyUserinfo = errors.New("the proxy URL must not contain user information; set MEISCOPE_PROXY_CREDENTIAL to a credential reference instead")

// Options are injectable parts (tests).
type Options struct {
	// EnvProxy reads HTTPS_PROXY / NO_PROXY when no explicit proxy is set;
	// nil uses http.ProxyFromEnvironment, or nothing after IgnoreEnvironment.
	EnvProxy func(*http.Request) (*url.URL, error)
	// PinnedOnly trusts the CA bundle and nothing else: the system roots are
	// not added, and no bundle is an error. The bundle is the
	// file in Config.CABundle, or PinnedPEM when that is empty.
	PinnedOnly bool
	// PinnedPEM is the bundle for PinnedOnly when Config.CABundle is empty
	// (enrol passes the Meiscope CA bundle built into the package).
	PinnedPEM []byte
}

// ErrNoPinnedCA is returned for PinnedOnly when there is no bundle at all.
var ErrNoPinnedCA = errors.New("no Meiscope CA bundle: this build carries none, so give the CA certificate file with --ca-bundle (or MEISCOPE_CA_BUNDLE); enrolment trusts only that CA")

// proxyConnectError is the failure of a CONNECT request through a proxy. It
// holds the status number only, never the reason phrase, which the proxy
// chooses and may repeat a sign-in in.
type proxyConnectError struct {
	host   string
	status int
}

func (e *proxyConnectError) Error() string {
	return fmt.Sprintf("proxy %s: the CONNECT answer was HTTP %d", e.host, e.status)
}

// HTTPStatus is the status number, for logs in metadata-only mode.
func (e *proxyConnectError) HTTPStatus() int { return e.status }

// NoName is the text of the error in metadata-only mode: the status number,
// with the word proxy but without the proxy's host.
func (e *proxyConnectError) NoName() string {
	return fmt.Sprintf("the proxy answered HTTP %d", e.status)
}

// redactor removes the proxy credential, raw and base64-encoded, from error
// text. A hostile proxy that echoes the sign-in in a malformed answer makes
// Go's transport quote it; the redactor takes it out of every error that
// flows through a round tripper it wraps.
type redactor struct {
	mu     sync.Mutex
	values []string
}

func (r *redactor) add(v string) {
	if v == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, have := range r.values {
		if have == v {
			return // the value is already redacted: keep it once, not per CONNECT
		}
	}
	r.values = append(r.values, base64.StdEncoding.EncodeToString([]byte(v)), v)
}

// wrap returns rt with the redaction of r, or rt itself when there is nothing
// to redact.
func (r *redactor) wrap(rt http.RoundTripper) http.RoundTripper {
	if r == nil || rt == nil {
		return rt
	}
	return &redacting{next: rt, red: r}
}

func (r *redactor) err(err error) error {
	if err == nil || r == nil {
		return err
	}
	r.mu.Lock()
	values := append([]string(nil), r.values...)
	r.mu.Unlock()
	if len(values) == 0 {
		return err
	}
	text := err.Error()
	changed := false
	for _, v := range values {
		if strings.Contains(text, v) {
			text = strings.ReplaceAll(text, v, "[redacted]")
			changed = true
		}
	}
	if !changed {
		return err
	}
	return &redactedError{text: text, err: err}
}

// redacting is an http.RoundTripper that redacts proxy credentials from
// errors.
type redacting struct {
	next http.RoundTripper
	red  *redactor
}

func (t *redacting) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(req)
	if err != nil {
		err = t.red.err(err)
	}
	return resp, err
}

// Direct returns the *http.Transport the wrapper wraps, or nil when the
// wrapped round tripper is not one. A caller that must reach a link-local
// service without the proxy (the Azure adapter's managed identity) takes this
// transport and removes the proxy from a copy of it.
func (t *redacting) Direct() *http.Transport {
	tr, _ := t.next.(*http.Transport)
	return tr
}

func (t *redacting) CloseIdleConnections() {
	if c, ok := t.next.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

// redactedError is an error whose text cannot carry a proxy credential.
type redactedError struct {
	text string
	err  error
}

func (e *redactedError) Error() string { return e.text }
func (e *redactedError) Unwrap() error { return e.err }

// redactors maps each transport built with a proxy credential to the redactor
// that knows its value, so that Redacted can wrap the round tripper a caller
// puts around it (identity.Store.Transport clones the transport, so the
// wrapping has to happen above the clone).
var redactors sync.Map // *http.Transport -> *redactor

// Redacted wraps rt with the redaction of the proxy credential that t carries,
// or returns rt when t has none. Callers that layer their own round tripper
// over the transport returned by Transport wrap it this way, so that a broken
// proxy cannot leak the sign-in in an error.
func Redacted(t *http.Transport, rt http.RoundTripper) http.RoundTripper {
	if t == nil {
		return rt
	}
	if r, ok := redactors.Load(t); ok {
		return r.(*redactor).wrap(rt)
	}
	return rt
}

// Transport returns an http.Transport for cfg. creds may be nil when no
// proxy credential is configured.
func Transport(cfg Config, creds credential.Source, opts Options) (*http.Transport, error) {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSHandshakeTimeout = 15 * time.Second
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	builtIn := opts.PinnedOnly && cfg.CABundle == ""
	if builtIn && len(opts.PinnedPEM) == 0 {
		return nil, ErrNoPinnedCA
	}
	if cfg.CABundle != "" || builtIn {
		pool := x509.NewCertPool()
		if !opts.PinnedOnly {
			if sys, err := x509.SystemCertPool(); err == nil && sys != nil {
				pool = sys
			}
		}
		pem, what := opts.PinnedPEM, "the built-in Meiscope CA bundle"
		if !builtIn {
			what = "CA bundle " + cfg.CABundle
			var err error
			if pem, err = readBundle(cfg.CABundle); err != nil {
				return nil, fmt.Errorf("CA bundle: %w", err)
			}
		}
		// A pinned bundle, built in or from a file, holds CA certificates
		// only: AppendCertsFromPEM alone would skip a private-key block and
		// take a leaf certificate as a root.
		if opts.PinnedOnly {
			if err := cabundle.Check(pem); err != nil {
				return nil, fmt.Errorf("%s: %w", what, err)
			}
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s: no PEM certificates found", what)
		}
		t.TLSClientConfig.RootCAs = pool
	}
	proxy, err := proxyFunc(cfg, opts)
	if err != nil {
		return nil, err
	}
	t.Proxy = proxy
	// A proxy can repeat anything in the reason phrase of its answer, our
	// sign-in included. Only the status number is kept.
	t.OnProxyConnectResponse = func(_ context.Context, proxyURL *url.URL, _ *http.Request, res *http.Response) error {
		if res.StatusCode == http.StatusOK {
			return nil
		}
		return &proxyConnectError{host: proxyURL.Host, status: res.StatusCode}
	}
	if cfg.CredentialRef != "" {
		if creds == nil {
			return nil, errors.New("MEISCOPE_PROXY_CREDENTIAL is set but there is no credential source")
		}
		red := new(redactor)
		redactors.Store(t, red)
		ref := cfg.CredentialRef
		t.GetProxyConnectHeader = func(ctx context.Context, proxyURL *url.URL, _ string) (http.Header, error) {
			s, err := credential.For(creds, credential.UserProxy).Get(ctx, ref)
			if err != nil {
				return nil, fmt.Errorf("proxy %s: credential %s: %w", proxyURL.Host, ref, err)
			}
			v := s.Reveal()
			red.add(v)
			if !strings.Contains(v, ":") {
				return nil, fmt.Errorf("proxy %s: credential %s must be user:password", proxyURL.Host, ref)
			}
			return http.Header{"Proxy-Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte(v))}}, nil
		}
	}
	return t, nil
}

// environment is the proxy when no setting names one.
var environment = http.ProxyFromEnvironment

// errNoSettings is the error of a client that was not built by Transport.
var errNoSettings = errors.New("this call does not use the proxy settings of the collector, which is a mistake in the program: nothing was sent")

// IgnoreEnvironment is called once, before any client is built, by a program whose
// settings are not in the environment: Transport then does not ask HTTPS_PROXY.
// Go's default transport fails from then on, so that a client that somebody
// forgot is seen and calls nothing, neither directly nor through a proxy of the
// machine. A test calls restore.
func IgnoreEnvironment() (restore func()) {
	std := http.DefaultTransport.(*http.Transport)
	oldEnvironment, oldProxy := environment, std.Proxy
	environment = func(*http.Request) (*url.URL, error) { return nil, nil }
	std.Proxy = func(*http.Request) (*url.URL, error) { return nil, errNoSettings }
	return func() { environment, std.Proxy = oldEnvironment, oldProxy }
}

func proxyFunc(cfg Config, opts Options) (func(*http.Request) (*url.URL, error), error) {
	if cfg.ProxyURL == "" {
		env := opts.EnvProxy
		if env == nil {
			env = environment
		}
		return func(r *http.Request) (*url.URL, error) {
			u, err := env(r)
			if err != nil {
				return nil, errors.New("invalid proxy in HTTPS_PROXY/HTTP_PROXY")
			}
			if u != nil && u.User != nil {
				return nil, ErrProxyUserinfo
			}
			return u, nil
		}, nil
	}
	u, err := url.Parse(cfg.ProxyURL)
	if err != nil {
		return nil, errors.New("MEISCOPE_PROXY_URL: not a URL")
	}
	if u.User != nil {
		return nil, fmt.Errorf("MEISCOPE_PROXY_URL: %w", ErrProxyUserinfo)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("MEISCOPE_PROXY_URL: want http://host:port or https://host:port, got scheme %q", u.Scheme)
	}
	bypass := splitNoProxy(cfg.NoProxy)
	return func(r *http.Request) (*url.URL, error) {
		if bypassed(r.URL.Hostname(), bypass) {
			return nil, nil
		}
		return u, nil
	}, nil
}

func splitNoProxy(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// bypassed matches host against NO_PROXY-style entries: "*", an exact host
// or IP, ".suffix" or "suffix" for a domain and its subdomains, or a CIDR.
func bypassed(host string, entries []string) bool {
	host = strings.ToLower(host)
	ip := net.ParseIP(host)
	for _, e := range entries {
		switch {
		case e == "*":
			return true
		case strings.Contains(e, "/"):
			if _, n, err := net.ParseCIDR(e); err == nil && ip != nil && n.Contains(ip) {
				return true
			}
		case host == strings.TrimPrefix(e, "."):
			return true
		case strings.HasSuffix(host, "."+strings.TrimPrefix(e, ".")):
			return true
		}
	}
	return false
}

// Client wraps a transport in an http.Client with a timeout. It never
// follows a redirect: a 3xx answer comes back to the caller as it is
// (redirect.Check turns it into an error), so a request body or a token is
// never replayed to a URL nobody configured.
func Client(t http.RoundTripper, timeout time.Duration) *http.Client {
	return &http.Client{Transport: t, Timeout: timeout, CheckRedirect: redirect.Refuse}
}
