// Package enroltest is a fake Meiscope core for tests: a TLS server with its
// own test CA that serves the enrolment surface of collector contract 0.10.0
// (POST /collector/v1/enrol, POST /collector/v1/certificate) and, over
// mTLS, GET /collector/v1/scopes, GET /collector/v1/owned-domains and POST
// /collector/v1/observations (the last two validated against the vendored
// contract by a submittest core). Certificates are issued for the CSR's
// public key, as the real core does.
package enroltest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/submit/submittest"
	"github.com/uvamai/meiscope-collector/internal/testpki"
)

// Tokens the fake core answers specially; any other non-empty token is
// redeemed once.
const (
	TokenUsed = "mse1_used" // 401
	TokenDup  = "mse1_dup"  // 409
	TokenBusy = "mse1_busy" // 503
)

// Name is the collector name the fake core approves (contract 0.10.0: a
// different name is 403).
const Name = "test-collector"

// Platform is the platform the fake core approves (contract 0.10.0: a
// different os, arch or package is 403).
var Platform = enrol.Platform{OS: "linux", Arch: "amd64", Package: "deb", Version: "0.4.0"}

// CollectorID is the id the fake core gives every collector.
const CollectorID = "0b7f3c52-6a2e-4c61-9d4b-2f8e1a7c5d10"

// Core is a running fake core.
type Core struct {
	URL      string
	CA       *testpki.CA
	ScopeKey ed25519.PrivateKey
	KeyID    string
	// Lifetime of issued collector certificates (default 30 days).
	Lifetime time.Duration
	// Submit serves GET /owned-domains and POST /observations (after the
	// mTLS check here): set its domains, read its batches.
	Submit *submittest.Core
	// EndOld, when set before the first request, ends a certificate at the first
	// use of the one that it was renewed to, as the real core does.
	EndOld bool
	// OnRequest, when set before the first request, is called with the path
	// of each request before it is answered.
	OnRequest func(path string)
	// DataMode is the value of the Meiscope-Data-Mode header on the core's
	// answers (default "full"); "" answers without the header, as a core older
	// than the header does.
	DataMode string
	// ID, when set between requests, is the collector id of the next
	// certificates (default CollectorID): a core that enrols the server as
	// another collector.
	ID string

	srv *httptest.Server
	t   testing.TB

	connections atomic.Int64

	mu       sync.Mutex
	redeemed map[string]bool
	scopes   []byte // GET /scopes answer
	now      func() time.Time
	failNext map[string][]int           // path -> statuses answered once each, in order
	failing  map[string]int             // path -> status answered until cleared
	issued   []identity.ScopeSigningKey // scope keys in later answers; nil: ScopeKeys()
	serials  map[string][]string
	before   map[string]string // serial of a renewed certificate -> the one before
	ended    map[string]bool
	// ClientSerials records the serial of the client certificate of each
	// authenticated request, in order.
	ClientSerials []string
	// Bodies records each request body by path (tests assert on what was
	// sent, e.g. that no private key was).
	Bodies map[string][][]byte
}

// NewCore starts a fake core and stops it at the end of the test.
func NewCore(t testing.TB) *Core {
	t.Helper()
	now := time.Now()
	ca := testpki.NewRoot(t, "fake core CA", now)
	_, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &Core{
		CA: ca, ScopeKey: sk, KeyID: "scope-test-1", Lifetime: 30 * 24 * time.Hour,
		t: t, redeemed: map[string]bool{}, Bodies: map[string][][]byte{},
		scopes: []byte(`{"scopes":[]}`), now: time.Now, DataMode: "full",
		failNext: map[string][]int{}, failing: map[string]int{}, serials: map[string][]string{},
		before: map[string]string{}, ended: map[string]bool{},
	}
	sub, err := submittest.NewCore()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sub.Close)
	c.Submit = sub
	leaf, key := ca.Issue(t, testpki.LeafTemplate("core.test", now.Add(-time.Hour), 24*time.Hour, "127.0.0.1"))
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(c.serve))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			c.connections.Add(1)
		}
	}
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{testpki.TLSCertificate(leaf, key)},
		ClientAuth:   tls.VerifyClientCertIfGiven, // as the real core: /enrol needs none
		ClientCAs:    pool,
		Time:         c.Now, // client certificates are checked at the core's (settable) time
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	c.srv = srv
	c.URL = srv.URL
	return c
}

// SetNow sets the core's clock: issued certificates start at now() and client
// certificates are verified at now(). Tests that drive the collector with a
// fake clock give the core the same clock.
func (c *Core) SetNow(now func() time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = now
}

// Now is the core's time.
func (c *Core) Now() time.Time {
	c.mu.Lock()
	now := c.now
	c.mu.Unlock()
	return now()
}

// DropConnections closes every connection to the core, as its idle timeout
// does between two calls that are hours apart: the next call needs a new
// handshake, which a fake clock alone does not bring about.
func (c *Core) DropConnections() { c.srv.CloseClientConnections() }

// FailNext makes the next len(statuses) requests on path answer with these
// statuses (a problem body), one each, before anything else is checked.
func (c *Core) FailNext(path string, statuses ...int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failNext[path] = append(c.failNext[path], statuses...)
}

// Fail makes every request on path answer with status until Fail(path, 0).
func (c *Core) Fail(path string, status int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if status == 0 {
		delete(c.failing, path)
		return
	}
	c.failing[path] = status
}

// SetScopesRaw sets the GET /scopes answer to b as is (tampered lists).
func (c *Core) SetScopesRaw(b []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.scopes = append([]byte(nil), b...)
}

// Sign signs payload with the core's scope key.
func (c *Core) Sign(payload []byte) []byte { return ed25519.Sign(c.ScopeKey, payload) }

// SerialsFor returns the client certificate serial of each request on path,
// in order ("" for a request without a client certificate).
func (c *Core) SerialsFor(path string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.serials[path]...)
}

// CAPEM is the core's CA certificate, PEM.
func (c *Core) CAPEM() string { return testpki.PEM(c.CA.Cert) }

// CAFile writes the CA certificate to a file in dir and returns its path
// (MEISCOPE_CA_BUNDLE for the first contact).
func (c *Core) CAFile(dir string) string {
	c.t.Helper()
	p := filepath.Join(dir, "core-ca.pem")
	if err := os.WriteFile(p, []byte(c.CAPEM()), 0o600); err != nil {
		c.t.Fatal(err)
	}
	return p
}

// Client is an HTTP client that trusts the core but presents no client
// certificate (the first contact).
func (c *Core) Client() *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(c.CA.Cert)
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool},
	}}
}

// Transport is a plain transport (no TLS settings) to wrap with
// identity.Store.Transport.
func (c *Core) Transport() *http.Transport { return &http.Transport{} }

// ScopeKeys returns the pinned-key list the core hands out.
func (c *Core) ScopeKeys() []identity.ScopeSigningKey {
	pub, _ := c.ScopeKey.Public().(ed25519.PublicKey)
	return []identity.ScopeSigningKey{{KeyID: c.KeyID, PublicKey: base64.StdEncoding.EncodeToString(pub)}}
}

// SetIssuedScopeKeys makes later enrol and renewal answers carry keys
// instead of ScopeKeys() (a core that rotates, or an impostor).
func (c *Core) SetIssuedScopeKeys(keys ...identity.ScopeSigningKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.issued = keys
}

func (c *Core) issuedKeys() []identity.ScopeSigningKey {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.issued != nil {
		return append([]identity.ScopeSigningKey(nil), c.issued...)
	}
	return c.ScopeKeys()
}

// SetScopes sets the GET /scopes answer: each payload is signed with the
// core's scope key.
func (c *Core) SetScopes(payloads ...[]byte) {
	type signed struct {
		Payload   json.RawMessage `json:"payload"`
		Signature []byte          `json:"signature"`
		KeyID     string          `json:"key_id"`
	}
	list := struct {
		Scopes []signed `json:"scopes"`
	}{Scopes: []signed{}}
	for _, p := range payloads {
		list.Scopes = append(list.Scopes, signed{Payload: p, Signature: ed25519.Sign(c.ScopeKey, p), KeyID: c.KeyID})
	}
	b, err := json.Marshal(list)
	if err != nil {
		c.t.Fatal(err)
	}
	c.mu.Lock()
	c.scopes = b
	c.mu.Unlock()
}

// LastClientSerial is the serial of the client certificate of the last
// authenticated request ("" if none).
func (c *Core) LastClientSerial() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.ClientSerials) == 0 {
		return ""
	}
	return c.ClientSerials[len(c.ClientSerials)-1]
}

// Connections returns how many connections were opened, also those that ended
// before a request because the certificate was refused.
func (c *Core) Connections() int { return int(c.connections.Load()) }

// TotalRequests returns how many requests reached the core on any path.
func (c *Core) TotalRequests() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, b := range c.Bodies {
		n += len(b)
	}
	return n
}

// BodiesFor returns the request bodies received on path, in order.
func (c *Core) BodiesFor(path string) [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([][]byte(nil), c.Bodies[path]...)
}

// Requests returns how many requests reached path.
func (c *Core) Requests(path string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.Bodies[path])
}

// SetDataMode sets the data mode the core answers with, on every route it
// serves (also the ones it delegates to its submit core).
func (c *Core) SetDataMode(m string) {
	c.mu.Lock()
	c.DataMode = m
	c.mu.Unlock()
	c.Submit.DataMode = m
}

// dataModeHeader sets the Meiscope-Data-Mode header of an answer.
func (c *Core) dataModeHeader(w http.ResponseWriter) {
	c.mu.Lock()
	m := c.DataMode
	c.mu.Unlock()
	if m != "" {
		w.Header().Set("Meiscope-Data-Mode", m)
	}
}

func problem(w http.ResponseWriter, status int, title string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "about:blank", "title": title, "status": status})
}

func (c *Core) serve(w http.ResponseWriter, r *http.Request) {
	c.dataModeHeader(w)
	if c.OnRequest != nil {
		c.OnRequest(r.URL.Path)
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	serial := ""
	c.mu.Lock()
	c.Bodies[r.URL.Path] = append(c.Bodies[r.URL.Path], body)
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		serial = r.TLS.PeerCertificates[0].SerialNumber.String()
		c.ClientSerials = append(c.ClientSerials, serial)
	}
	c.serials[r.URL.Path] = append(c.serials[r.URL.Path], serial)
	if old := c.before[serial]; old != "" {
		c.ended[old] = true
	}
	ended := c.EndOld && c.ended[serial]
	forced := c.failing[r.URL.Path]
	if q := c.failNext[r.URL.Path]; forced == 0 && len(q) > 0 {
		forced, c.failNext[r.URL.Path] = q[0], q[1:]
	}
	c.mu.Unlock()
	if forced != 0 {
		problem(w, forced, http.StatusText(forced))
		return
	}

	if ended {
		problem(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	authed := r.TLS != nil && len(r.TLS.PeerCertificates) > 0
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/collector/v1/enrol":
		var req struct {
			Token    string         `json:"token"`
			Name     string         `json:"name"`
			Platform enrol.Platform `json:"platform"`
			CSR      string         `json:"csr"`
		}
		if json.Unmarshal(body, &req) != nil || req.CSR == "" || req.Name == "" || req.Platform.Version == "" {
			problem(w, http.StatusBadRequest, "malformed request")
			return
		}
		if req.Name != Name || req.Platform.OS != Platform.OS || req.Platform.Arch != Platform.Arch || req.Platform.Package != Platform.Package {
			problem(w, http.StatusForbidden, "enrolment_refused")
			return
		}
		c.mu.Lock()
		used := c.redeemed[req.Token]
		c.mu.Unlock()
		switch {
		case req.Token == TokenUsed || used:
			problem(w, http.StatusUnauthorized, "token refused")
			return
		case req.Token == TokenDup:
			problem(w, http.StatusConflict, "collector name exists")
			return
		case req.Token == TokenBusy:
			problem(w, http.StatusServiceUnavailable, "CA did not issue")
			return
		}
		cred, err := c.issue(req.CSR)
		if err != nil {
			problem(w, http.StatusBadRequest, err.Error())
			return
		}
		c.mu.Lock()
		c.redeemed[req.Token] = true
		c.mu.Unlock()
		writeCred(w, cred)
	case r.Method == http.MethodPost && r.URL.Path == "/collector/v1/certificate":
		if !authed {
			problem(w, http.StatusUnauthorized, "not authenticated")
			return
		}
		var req struct {
			CSR string `json:"csr"`
		}
		if json.Unmarshal(body, &req) != nil {
			problem(w, http.StatusBadRequest, "malformed request")
			return
		}
		cred, err := c.issue(req.CSR)
		if err != nil {
			problem(w, http.StatusBadRequest, err.Error())
			return
		}
		if b, _ := pem.Decode([]byte(cred.CertificateChain)); b != nil {
			if leaf, err := x509.ParseCertificate(b.Bytes); err == nil {
				c.mu.Lock()
				c.before[leaf.SerialNumber.String()] = serial
				c.mu.Unlock()
			}
		}
		writeCred(w, cred)
	case r.Method == http.MethodGet && r.URL.Path == "/collector/v1/scopes":
		if !authed {
			problem(w, http.StatusUnauthorized, "not authenticated")
			return
		}
		c.mu.Lock()
		b := c.scopes
		c.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	case (r.Method == http.MethodGet && r.URL.Path == "/collector/v1/owned-domains") ||
		(r.Method == http.MethodPost && r.URL.Path == "/collector/v1/observations"):
		if !authed {
			problem(w, http.StatusUnauthorized, "not authenticated")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		c.Submit.Config.Handler.ServeHTTP(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/collector/v1/health":
		// The body is kept in Bodies; the core answers 204 as 0.13.0 says.
		if !authed {
			problem(w, http.StatusUnauthorized, "not authenticated")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		problem(w, http.StatusNotFound, "not found")
	}
}

func writeCred(w http.ResponseWriter, cred identity.Credentials) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(cred)
}

// issue checks the CSR as the core does (self-signed, asks for nothing) and
// issues a client certificate for its public key.
func (c *Core) issue(csrPEM string) (identity.Credentials, error) {
	b, _ := pem.Decode([]byte(csrPEM))
	if b == nil || b.Type != "CERTIFICATE REQUEST" {
		return identity.Credentials{}, fmt.Errorf("not a PEM CSR")
	}
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		return identity.Credentials{}, err
	}
	if err := csr.CheckSignature(); err != nil {
		return identity.Credentials{}, err
	}
	if len(csr.Subject.Names) != 0 || len(csr.Extensions) != 0 || len(csr.DNSNames) != 0 || len(csr.URIs) != 0 {
		return identity.Credentials{}, fmt.Errorf("the CSR asks for something")
	}
	now := c.Now()
	id := CollectorID
	if c.ID != "" {
		id = c.ID
	}
	u, _ := url.Parse("urn:meiscope:collector:5e0c2a7d-0000-4000-8000-000000000001:" + id)
	tmpl := &x509.Certificate{
		NotBefore:   now.Add(-time.Minute),
		NotAfter:    now.Add(c.Lifetime),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:        []*url.URL{u},
	}
	tmpl.Subject.CommonName = id
	leaf := testpki.Create(c.t, tmpl, c.CA.Cert, csr.PublicKey, c.CA.Key)
	return identity.Credentials{
		CollectorID:      id,
		CertificateChain: testpki.PEM(leaf, c.CA.Cert),
		CABundle:         c.CAPEM(),
		ScopeSigningKeys: c.issuedKeys(),
		NotAfter:         leaf.NotAfter,
	}, nil
}
