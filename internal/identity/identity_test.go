package identity_test

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/testpki"
)

// enrolled enrols a fresh key against core and saves it in a temp dir.
func enrolled(t *testing.T, core *enroltest.Core) (*identity.Store, string) {
	t.Helper()
	key, err := identity.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := identity.CSR(key)
	if err != nil {
		t.Fatal(err)
	}
	cl, err := enrol.New(core.URL, core.Client(), "test")
	if err != nil {
		t.Fatal(err)
	}
	cred, err := cl.Enrol(context.Background(), "mse1_"+t.Name(), enroltest.Name, enroltest.Platform, csr)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "state")
	s, err := identity.Save(dir, core.URL, key, cred)
	if err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func TestCSRAsksForNothing(t *testing.T) {
	key, err := identity.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	p, err := identity.CSR(key)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode([]byte(p))
	if b == nil || b.Type != "CERTIFICATE REQUEST" {
		t.Fatalf("not a PEM CSR: %q", p)
	}
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatal(err)
	}
	if len(csr.Subject.Names) != 0 || len(csr.Extensions) != 0 ||
		len(csr.DNSNames)+len(csr.IPAddresses)+len(csr.URIs)+len(csr.EmailAddresses) != 0 {
		t.Fatalf("CSR asks for something: %+v", csr)
	}
	if strings.Contains(p, "PRIVATE KEY") {
		t.Fatal("the CSR must not carry the private key")
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	core := enroltest.NewCore(t)
	s, dir := enrolled(t, core)
	if s.CollectorID() != enroltest.CollectorID || s.CoreURL() != core.URL {
		t.Fatalf("id %q core %q", s.CollectorID(), s.CoreURL())
	}
	got, err := identity.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.CollectorID() != s.CollectorID() || got.CoreURL() != s.CoreURL() ||
		!got.NotAfter().Equal(s.NotAfter()) || len(got.ScopeKeys()) != 1 ||
		got.ScopeKeys()[0] != core.ScopeKeys()[0] {
		t.Fatalf("loaded %+v, saved %+v", got, s)
	}
	if ok, err := identity.Exists(dir); !ok || err != nil {
		t.Fatalf("Exists after Save: %v, %v", ok, err)
	}
	// No temporary files are left behind.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			t.Fatalf("leftover temporary file %s", e.Name())
		}
	}
	if runtime.GOOS == "windows" {
		return // the rest is about POSIX modes
	}
	st, err := os.Stat(filepath.Join(dir, "identity.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("identity.pem mode %v, want 0600", st.Mode().Perm())
	}
	ds, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ds.Mode().Perm() != 0o700 {
		t.Fatalf("state dir mode %v, want 0700", ds.Mode().Perm())
	}
}

func TestLoadRefusesIdentityReadableByOthers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions only")
	}
	core := enroltest.NewCore(t)
	_, dir := enrolled(t, core)
	if err := os.Chmod(filepath.Join(dir, "identity.pem"), 0o644); err != nil { //nolint:gosec // the test makes the file readable by others on purpose
		t.Fatal(err)
	}
	if _, err := identity.Load(dir); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("err %v, want a refusal that names 0600", err)
	}
}

func TestLoadNotEnrolled(t *testing.T) {
	if _, err := identity.Load(t.TempDir()); err == nil || !strings.Contains(err.Error(), "enrol") {
		t.Fatalf("err %v", err)
	}
}

func TestSaveRefusesBadCredentials(t *testing.T) {
	core := enroltest.NewCore(t)
	key, _ := identity.NewKey()
	csr, _ := identity.CSR(key)
	cl, _ := enrol.New(core.URL, core.Client(), "test")
	good, err := cl.Enrol(context.Background(), "mse1_good", enroltest.Name, enroltest.Platform, csr)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := identity.NewKey()
	cases := map[string]func(c *identity.Credentials){
		"no collector id": func(c *identity.Credentials) { c.CollectorID = "" },
		"no certificate":  func(c *identity.Credentials) { c.CertificateChain = "" },
		"wrong block": func(c *identity.Credentials) {
			c.CertificateChain = "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n"
		},
		"no CA bundle": func(c *identity.Credentials) { c.CABundle = "not pem" },
		"no scope key": func(c *identity.Credentials) { c.ScopeSigningKeys = nil },
		"three scope keys": func(c *identity.Credentials) {
			c.ScopeSigningKeys = append(c.ScopeSigningKeys, c.ScopeSigningKeys[0], c.ScopeSigningKeys[0])
		},
		"short scope key": func(c *identity.Credentials) { c.ScopeSigningKeys[0].PublicKey = "AAAA" },
		"bad key id":      func(c *identity.Credentials) { c.ScopeSigningKeys[0].KeyID = "Bad Key" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := good
			c.ScopeSigningKeys = append([]identity.ScopeSigningKey(nil), good.ScopeSigningKeys...)
			mutate(&c)
			if _, err := identity.Save(filepath.Join(t.TempDir(), "s"), core.URL, key, c); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	t.Run("certificate for another key", func(t *testing.T) {
		if _, err := identity.Save(filepath.Join(t.TempDir(), "s"), core.URL, other, good); err == nil {
			t.Fatal("accepted a certificate that is not for the key")
		}
	})
}

func TestRenewAtTwoThirds(t *testing.T) {
	core := enroltest.NewCore(t)
	core.Lifetime = 30 * 24 * time.Hour
	s, _ := enrolled(t, core)
	want := s.NotBefore().Add(s.NotAfter().Sub(s.NotBefore()) * 2 / 3)
	if !s.RenewAt().Equal(want) {
		t.Fatalf("RenewAt %v, want %v", s.RenewAt(), want)
	}
	if d := s.RenewAt().Sub(s.NotBefore()); d < 19*24*time.Hour || d > 21*24*time.Hour {
		t.Fatalf("renewal %v after issuance, want about 20 days", d)
	}
}

func get(t *testing.T, hc *http.Client, url string) int {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, url, http.NoBody)
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestTransportPresentsCertificateAndFollowsRenewal(t *testing.T) {
	core := enroltest.NewCore(t)
	s, dir := enrolled(t, core)
	hc := &http.Client{Timeout: 10 * time.Second, Transport: s.Transport(core.Transport())}
	if code := get(t, hc, core.URL+"/collector/v1/scopes"); code != http.StatusOK {
		t.Fatalf("GET /scopes over mTLS: %d", code)
	}
	first := core.LastClientSerial()

	// Renew with a new key; the same client must present the new certificate.
	key2, _ := identity.NewKey()
	csr2, _ := identity.CSR(key2)
	cl, _ := enrol.New(core.URL, hc, "test")
	cred, err := cl.Renew(context.Background(), csr2)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Replace(key2, cred); err != nil {
		t.Fatal(err)
	}
	if code := get(t, hc, core.URL+"/collector/v1/scopes"); code != http.StatusOK {
		t.Fatalf("GET /scopes after renewal: %d", code)
	}
	second := core.LastClientSerial()
	if second == first {
		t.Fatal("the transport still presents the old certificate after Replace")
	}
	// The renewed identity is what a restart loads.
	got, err := identity.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !got.NotAfter().Equal(s.NotAfter()) {
		t.Fatal("Load does not return the renewed certificate")
	}
}

func TestTransportTrustsOnlyThePinnedCA(t *testing.T) {
	core := enroltest.NewCore(t)
	s, _ := enrolled(t, core)
	other := enroltest.NewCore(t) // a different CA
	hc := &http.Client{Timeout: 10 * time.Second, Transport: s.Transport(nil)}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, other.URL+"/collector/v1/scopes", http.NoBody)
	if resp, err := hc.Do(req); err == nil {
		_ = resp.Body.Close()
		t.Fatal("connected to a core whose certificate is not from the pinned CA")
	}
}

func TestReplaceRefusesAnotherCollector(t *testing.T) {
	core := enroltest.NewCore(t)
	s, _ := enrolled(t, core)
	key, _ := identity.NewKey()
	ca := testpki.NewRoot(t, "x", time.Now())
	leaf := testpki.Create(t, testpki.LeafTemplate("x", time.Now(), time.Hour), ca.Cert, key.Public(), ca.Key)
	cred := identity.Credentials{
		CollectorID: "another", CertificateChain: testpki.PEM(leaf), CABundle: testpki.PEM(ca.Cert),
		ScopeSigningKeys: s.ScopeKeys(),
	}
	if err := s.Replace(key, cred); err == nil {
		t.Fatal("Replace accepted credentials for another collector")
	}
}

// TestReloadTakesARenewalSavedByAnotherProcess: a standalone command holds
// the identity it loaded at start; Reload takes the renewal the service has
// saved since, and nothing else.
func TestReloadTakesARenewalSavedByAnotherProcess(t *testing.T) {
	core := enroltest.NewCore(t)
	svc, dir := enrolled(t, core)
	cmd, err := identity.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := cmd.Reload(); ok || err != nil {
		t.Fatalf("Reload with nothing new on disk: %v, %v", ok, err)
	}
	gen := cmd.Generation()
	hc := &http.Client{Timeout: 10 * time.Second, Transport: cmd.Transport(core.Transport())}
	if code := get(t, hc, core.URL+"/collector/v1/scopes"); code != http.StatusOK {
		t.Fatalf("GET /scopes: %d", code)
	}
	first := core.LastClientSerial()

	// The service renews, a second later on the core's clock.
	now := time.Now().Add(time.Second)
	core.SetNow(func() time.Time { return now })
	key2, _ := identity.NewKey()
	csr2, _ := identity.CSR(key2)
	cl, _ := enrol.New(core.URL, &http.Client{Timeout: 10 * time.Second, Transport: svc.Transport(core.Transport())}, "test")
	cred, err := cl.Renew(context.Background(), csr2)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Replace(key2, cred); err != nil {
		t.Fatal(err)
	}
	if ok, err := cmd.Reload(); !ok || err != nil {
		t.Fatalf("Reload after a renewal: %v, %v", ok, err)
	}
	if cmd.Generation() == gen || !cmd.NotAfter().Equal(svc.NotAfter()) {
		t.Fatal("the renewed certificate is not current after Reload")
	}
	if code := get(t, hc, core.URL+"/collector/v1/scopes"); code != http.StatusOK || core.LastClientSerial() == first {
		t.Fatalf("after Reload: %d, the same client must present the renewed certificate", code)
	}
	// Once taken, the same renewal is not new any more.
	if ok, err := cmd.Reload(); ok || err != nil {
		t.Fatalf("second Reload: %v, %v", ok, err)
	}
}

// TestReloadRefusesAnotherIdentity: a later certificate that was saved for
// another collector, or for another core, is not a renewal of this one. A
// command whose collector was revoked must stop on a host that was enrolled
// again meanwhile, not go on under the new identity.
func TestReloadRefusesAnotherIdentity(t *testing.T) {
	const url, id = "https://core.example", "collector-1"
	ca := testpki.NewRoot(t, "core CA", time.Now())
	save := func(t *testing.T, dir, core, collector string, from time.Time) {
		t.Helper()
		key, err := identity.NewKey()
		if err != nil {
			t.Fatal(err)
		}
		leaf := testpki.Create(t, testpki.LeafTemplate(collector, from, time.Hour), ca.Cert, key.Public(), ca.Key)
		if _, err := identity.Save(dir, core, key, identity.Credentials{
			CollectorID: collector, CertificateChain: testpki.PEM(leaf), CABundle: testpki.PEM(ca.Cert),
			ScopeSigningKeys: []identity.ScopeSigningKey{scopeKey(t, "k1")},
		}); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now().Add(-time.Minute).Truncate(time.Second)
	for name, c := range map[string]struct {
		core, id string
		want     bool
	}{
		"another collector id":      {url, "collector-2", false},
		"another core URL":          {"https://other.example", id, false},
		"control: the same of both": {url, id, true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			save(t, dir, url, id, start)
			s, err := identity.Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			gen, notBefore := s.Generation(), s.NotBefore()
			save(t, dir, c.core, c.id, start.Add(30*time.Second))
			ok, err := s.Reload()
			if ok != c.want || err != nil {
				t.Fatalf("Reload: %v, %v, want %v", ok, err, c.want)
			}
			if s.CollectorID() != id || s.CoreURL() != url {
				t.Fatalf("now collector %s at %s", s.CollectorID(), s.CoreURL())
			}
			if !c.want && (s.Generation() != gen || !s.NotBefore().Equal(notBefore)) {
				t.Fatal("Reload said no, but the certificate in use changed")
			}
		})
	}
}

// TestCheckHandOverPreparesTheDirectoryAndLeavesNothing: where Save could
// keep an identity the check passes, a missing directory is created
// owner-only as Save does, and no probe stays behind (the cases that need
// root are in handover_unix_test.go).
func TestCheckHandOverPreparesTheDirectoryAndLeavesNothing(t *testing.T) {
	base := t.TempDir()
	for _, d := range []string{base, filepath.Join(base, "missing", "state")} {
		if err := identity.CheckHandOver(d); err != nil {
			t.Fatalf("%s: %v", d, err)
		}
		if ents, err := besidesTheLock(d); err != nil || len(ents) != 0 {
			t.Fatalf("%s: the check left %v behind (%v)", d, ents, err)
		}
		st, err := os.Stat(d)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && st.Mode().Perm() != 0o700 {
			t.Fatalf("%s: mode %v, want 0700", d, st.Mode().Perm())
		}
	}
	// So is a directory created on the way: who can write there can replace
	// the state directory.
	if st, err := os.Stat(filepath.Join(base, "missing")); err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o700) {
		t.Fatalf("the created parent: %v (%v), want 0700", st.Mode().Perm(), err)
	}
}

// TestCheckHandOverReportsAProbeItCannotRemove: a state directory in which a
// file can be created but not removed is not one to spend the code on.
func TestCheckHandOverReportsAProbeItCannotRemove(t *testing.T) {
	restore := identity.OnRename(func(root *os.Root, name string) {
		// Known to the check for a shared directory when enrol is killed here.
		if !strings.HasPrefix(name, ".enrol-check-") {
			t.Errorf("the probe is named %s", name)
		}
		if err := root.Remove(name); err != nil { // the check then fails to
			t.Error(err)
		}
	})
	defer restore()
	err := identity.CheckHandOver(t.TempDir())
	if !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "The enrolment code was not used") {
		t.Fatalf("check: %v, want the failed removal and that the code was not used", err)
	}
}

// besidesTheLock lists dir without the two locks that a check takes: their
// files stay.
func besidesTheLock(dir string) ([]os.DirEntry, error) {
	ents, err := os.ReadDir(dir)
	return slices.DeleteFunc(ents, func(e os.DirEntry) bool { return e.Name() == identity.LockFile || e.Name() == statedir.PrivacyLock }), err
}
