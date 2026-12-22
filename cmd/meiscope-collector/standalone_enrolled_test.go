package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/submit"
	"github.com/uvamai/meiscope-collector/internal/testpki"
)

const notEnrolledWarning = "this host is not enrolled"

// otherCAFile writes a CA that did not issue the core's certificate.
func otherCAFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "other-ca.pem")
	if err := os.WriteFile(p, []byte(testpki.PEM(testpki.NewRoot(t, "Some Other CA", time.Now()).Cert)), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func (f *enrolledFixture) adapterRun(t *testing.T, env map[string]string) (stderr string, err error) {
	t.Helper()
	all := map[string]string{envStateDir: f.dir, "MEISCOPE_CORE_URL": f.core.URL, "MEISCOPE_LOG_FORMAT": "text", "MEISCOPE_FEATURE_LOCAL_STORE_V1": "true"}
	for k, v := range env {
		all[k] = v
	}
	var out, errb bytes.Buffer
	err = adapterCmd(context.Background(), []string{"run", "--config", writeConfig(t)}, &out, &errb, envOf(all), adapterTestDeps(nil))
	if out.Len() != 0 {
		t.Fatalf("observations on stdout with a core configured:\n%s", out.String())
	}
	return errb.String(), err
}

// mTLSOnly fails unless every request on path carried a client certificate
// and there was at least one.
func (f *enrolledFixture) mTLSOnly(t *testing.T, path string) {
	t.Helper()
	serials := f.core.SerialsFor(path)
	if len(serials) == 0 {
		t.Fatalf("%s: no request reached the core", path)
	}
	for _, s := range serials {
		if s == "" {
			t.Fatalf("%s: a request without the collector certificate: %q", path, serials)
		}
	}
}

// TestAdapterRunOnEnrolledHostUsesThePinnedIdentity: on an enrolled host,
// adapter run reaches the core as run does (SENT-2): with the collector
// certificate, trusting the CA bundle pinned at enrolment. The system roots
// and MEISCOPE_CA_BUNDLE (here a CA that did not issue the core's
// certificate) play no part.
func TestAdapterRunOnEnrolledHostUsesThePinnedIdentity(t *testing.T) {
	f := newEnrolledFixture(t, clock.NewFake(time.Now().Truncate(time.Second)), 0)
	stderr, err := f.adapterRun(t, map[string]string{"MEISCOPE_CA_BUNDLE": otherCAFile(t)})
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if len(f.core.Submit.Batches()) == 0 || len(f.core.Submit.Errors()) != 0 {
		t.Fatalf("%d batches, errors %v\n%s", len(f.core.Submit.Batches()), f.core.Submit.Errors(), stderr)
	}
	f.mTLSOnly(t, submit.ObservationsPath)
	if strings.Contains(stderr, notEnrolledWarning) {
		t.Fatalf("enrolled host warned as not enrolled:\n%s", stderr)
	}
}

// TestAdapterRunOnEnrolledHostTrustsOnlyThePin: the pinned bundle is the
// only trust for the core. With another CA pinned, the core's certificate
// is refused even though MEISCOPE_CA_BUNDLE names the CA that issued it.
func TestAdapterRunOnEnrolledHostTrustsOnlyThePin(t *testing.T) {
	f := newEnrolledFixture(t, clock.NewFake(time.Now().Truncate(time.Second)), 0)
	other, err := os.ReadFile(filepath.Clean(otherCAFile(t)))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, "ca.pem"), other, 0o600); err != nil { // #nosec G703 -- a test temp file
		t.Fatal(err)
	}
	before := f.core.TotalRequests()
	stderr, err := f.adapterRun(t, map[string]string{"MEISCOPE_CA_BUNDLE": f.core.CAFile(t.TempDir())})
	if err == nil || len(f.core.Submit.Batches()) != 0 || f.core.TotalRequests() != before {
		t.Fatalf("err %v, %d batches, %d requests served\n%s", err, len(f.core.Submit.Batches()), f.core.TotalRequests()-before, stderr)
	}
	t.Logf("refused with: %v", err)
}

// TestStandaloneCommandsRefuseABadIdentity: on an enrolled host neither
// command falls back to the system roots. An identity for another core, or
// one that cannot be loaded, stops the command before any call to the core.
func TestStandaloneCommandsRefuseABadIdentity(t *testing.T) {
	f := newEnrolledFixture(t, clock.NewFake(time.Now().Truncate(time.Second)), 0)
	cs, _ := fakeCTServices(t)
	ctPoll := func(env map[string]string) error {
		all := map[string]string{envStateDir: f.dir, "MEISCOPE_CORE_URL": f.core.URL, "MEISCOPE_CT_CERTSPOTTER_URL": cs.URL, "MEISCOPE_CT_CRTSH_FALLBACK": "false"}
		for k, v := range env {
			all[k] = v
		}
		var out, errb bytes.Buffer
		return ctPollCmd(context.Background(), nil, &out, &errb, envOf(all), testDeps(nil))
	}
	before := f.core.TotalRequests()

	elsewhere := map[string]string{"MEISCOPE_CORE_URL": "https://core.elsewhere.test"}
	if _, err := f.adapterRun(t, elsewhere); err == nil || !strings.Contains(err.Error(), "enrolled with the core at "+f.core.URL) {
		t.Fatalf("adapter run, another core: %v", err)
	}
	if err := ctPoll(elsewhere); err == nil || !strings.Contains(err.Error(), "enrolled with the core at "+f.core.URL) {
		t.Fatalf("ct-poll, another core: %v", err)
	}

	// Credentials in MEISCOPE_CORE_URL are not printed (S23-3).
	secret := map[string]string{"MEISCOPE_CORE_URL": "https://operator:s3cret-value@core.elsewhere.test"} //nolint:gosec // synthetic credentials: the test proves they are not printed
	_, adapterErr := f.adapterRun(t, secret)
	rtErr := func() error {
		_, err := newEnrolledRuntime(f.getenv, platform.Config{CoreURL: secret["MEISCOPE_CORE_URL"]}, quietLog(), f.deps())
		return err
	}()
	for name, err := range map[string]error{"adapter run": adapterErr, "ct-poll": ctPoll(secret), "run": rtErr} {
		if err == nil || !strings.Contains(err.Error(), "MEISCOPE_CORE_URL is https://REDACTED@core.elsewhere.test, but this collector enrolled with the core at "+f.core.URL) {
			t.Fatalf("%s, credentials in the URL: %v", name, err)
		}
		if strings.Contains(err.Error(), "s3cret-value") || strings.Contains(err.Error(), "operator") {
			t.Fatalf("%s printed the credentials in MEISCOPE_CORE_URL: %v", name, err)
		}
	}

	if err := os.WriteFile(filepath.Join(f.dir, "identity.pem"), []byte("not an identity\n"), 0o600); err != nil { // #nosec G703 -- a test temp file
		t.Fatal(err)
	}
	// MEISCOPE_CA_BUNDLE would let the old, unpinned client reach the core.
	bundle := map[string]string{"MEISCOPE_CA_BUNDLE": f.core.CAFile(t.TempDir())}
	if _, err := f.adapterRun(t, bundle); err == nil {
		t.Fatal("adapter run went on with an identity that does not load")
	}
	if err := ctPoll(bundle); err == nil {
		t.Fatal("ct-poll went on with an identity that does not load")
	}
	if n := f.core.TotalRequests() - before; n != 0 {
		t.Fatalf("%d requests reached the core", n)
	}
}

// TestCTPollOnEnrolledHostUsesThePinnedIdentity: ct-poll on an enrolled
// host reads the owned domains and submits over mTLS with the pinned CA
// (SENT-2), with no client injected and nothing but the pin to trust the
// core's private CA.
func TestCTPollOnEnrolledHostUsesThePinnedIdentity(t *testing.T) {
	f := newEnrolledFixture(t, clock.NewFake(time.Now().Truncate(time.Second)), 0)
	cs, _ := fakeCTServices(t)
	f.core.Submit.SetDomains("owned.example")
	env := map[string]string{
		envStateDir: f.dir, "MEISCOPE_CORE_URL": f.core.URL, "MEISCOPE_LOG_FORMAT": "text",
		"MEISCOPE_CT_CERTSPOTTER_URL": cs.URL, "MEISCOPE_CT_CRTSH_FALLBACK": "false",
	}
	var out, errb bytes.Buffer
	if err := ctPollCmd(context.Background(), nil, &out, &errb, envOf(env), testDeps(nil)); err != nil {
		t.Fatalf("%v\n%s", err, errb.String())
	}
	if n := len(f.core.Submit.Batches()); n != 1 || len(f.core.Submit.Errors()) != 0 {
		t.Fatalf("%d batches, errors %v", n, f.core.Submit.Errors())
	}
	f.mTLSOnly(t, submit.OwnedDomainsPath)
	f.mTLSOnly(t, submit.ObservationsPath)
	if strings.Contains(errb.String(), notEnrolledWarning) {
		t.Fatalf("enrolled host warned as not enrolled:\n%s", errb.String())
	}
}

func TestRedactURL(t *testing.T) {
	for _, c := range [][2]string{ //nolint:gosec // synthetic credentials: the test proves they are not printed
		{"https://core.example.test", "https://core.example.test"},
		{"https://core.example.test:8443/api/", "https://core.example.test:8443/api/"},
		{"https://user:pass@core.example.test/api", "https://REDACTED@core.example.test/api"},
		{"https://token-as-user@core.example.test", "https://REDACTED@core.example.test"},
		{" https://u:p@core.example.test ", "https://REDACTED@core.example.test"},
		{"https://u:p@core.example.test:bad-port/api", "(a URL that cannot be parsed)"},
	} {
		if got := redactURL(c[0]); got != c[1] {
			t.Errorf("redactURL(%q) = %q, want %q", c[0], got, c[1])
		}
	}
}
