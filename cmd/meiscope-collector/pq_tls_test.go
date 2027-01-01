package main

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/testpki"
)

// The program that ships negotiates X25519MLKEM768 with its core. A go:debug
// line in a file of this package, a godebug line in go.mod or an older go line
// there can switch that off for the program and its tests, and not for the
// tests of a library package, so this check belongs here.
func TestProgramNegotiatesHybridKeyExchange(t *testing.T) {
	ca := testpki.NewRoot(t, "core CA", time.Now())
	leaf, leafKey := ca.Issue(t, testpki.LeafTemplate("core.test", time.Now().Add(-time.Hour), 24*time.Hour, "127.0.0.1"))
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{testpki.TLSCertificate(leaf, leafKey)}}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	key, err := identity.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	own := testpki.Create(t, testpki.LeafTemplate("c1", time.Now().Add(-time.Minute), time.Hour), ca.Cert, key.Public(), ca.Key)
	dir := filepath.Join(t.TempDir(), "state")
	if _, err := identity.Save(dir, srv.URL, key, identity.Credentials{
		CollectorID: "c1", CertificateChain: testpki.PEM(own), CABundle: testpki.PEM(ca.Cert),
		ScopeSigningKeys: []identity.ScopeSigningKey{{KeyID: "k1", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}},
	}); err != nil {
		t.Fatal(err)
	}
	getenv := func(name string) string {
		if name == envStateDir {
			return dir
		}
		return ""
	}
	client, _, err := enrolledCoreClient(true, getenv, srv.URL, nil, nil, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	res, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.TLS == nil {
		t.Fatal("the answer did not come over TLS")
	}
	if res.TLS.CurveID != tls.X25519MLKEM768 {
		t.Errorf("key exchange = %v, want X25519MLKEM768", res.TLS.CurveID)
	}
}
