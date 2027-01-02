package enrol_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/submit/submittest"
)

// recorder keeps every response body, so the test can check what the fake
// core answered as well as what the client sent.
type recorder struct {
	next   http.RoundTripper
	bodies [][]byte
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := r.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	r.bodies = append(r.bodies, b)
	resp.Body = io.NopCloser(bytes.NewReader(b))
	return resp, nil
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestEnrolMatchesVendoredContract checks POST /enrol against the vendored
// api/collector.yaml (byte-identical to the core's file): the body the
// client sends is a valid EnrolmentRequest, and the fake core's answer,
// which the client parses, is a valid CollectorCredentials. So a contract
// change to either schema fails here, not at a customer's enrolment.
func TestEnrolMatchesVendoredContract(t *testing.T) {
	spec, err := submittest.LoadSpec(submittest.VendoredSpecPath())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(submittest.VendoredSpecPath())
	if err != nil {
		t.Fatal(err)
	}
	// Re-checked for 0.12.1 (31 Dec 2026, WP-windows-msi-device-type):
	// EnrolmentRequest's own fields and CollectorCredentials are
	// byte-identical to 0.12.0. The only change is EnrolmentPlatform's os
	// and package enums widening to include windows and msi - a real
	// Windows build already sends exactly those values unconditionally
	// (cmd/meiscope-collector/enrol.go's buildPlatform(),
	// settings_msi_windows.go's packaged()), so this is still nothing new
	// for this client. It is a real change on the core's side, not a
	// no-op: before the core took windows/msi, it refused every windows_msi
	// enrolment with 403 (platform_mismatch, counted against the code);
	// an older core still does.
	// Re-checked for 0.13.1 (2 Jan 2027; 0.13.1 changes only the health report): /enrol, EnrolmentRequest,
	// EnrolmentPlatform and CollectorCredentials are unchanged; only
	// description text says "customer" for "tenant". The changes are on
	// POST /health (stored, 429 with Retry-After, no 503 not_in_use).
	// Re-checked for 0.13.3 (2 Jan 2027; 0.13.2 and 0.13.3 change
	// description text only: GET /scan-state, origin search and
	// addresses_answered): /enrol, EnrolmentRequest, EnrolmentPlatform and
	// CollectorCredentials are byte-identical to 0.13.1.
	if !strings.Contains(string(raw), "\n  version: 0.13.3\n") {
		t.Fatal("the vendored contract is not 0.13.3: re-check /enrol (name and platform) against the new version")
	}

	core := enroltest.NewCore(t)
	hc := core.Client()
	rec := &recorder{next: hc.Transport}
	hc.Transport = rec
	cl, err := enrol.New(core.URL, hc, "meiscope-collector/test")
	if err != nil {
		t.Fatal(err)
	}
	for _, pkg := range []string{"deb", "rpm", "container"} {
		p := enroltest.Platform
		p.Package = pkg
		if err := spec.Validate("EnrolmentPlatform", mustJSON(t, p)); err != nil {
			t.Errorf("platform package %q: %v", pkg, err)
		}
	}
	// 0.12.1: windows/msi is a separate pair,
	// not just another package value on Linux, so it needs its own case
	// (the deb/rpm/container loop above would
	// still pass even if windows/msi had never been added).
	windows := enrol.Platform{OS: "windows", Arch: "amd64", Package: "msi", Version: enroltest.Platform.Version}
	if err := spec.Validate("EnrolmentPlatform", mustJSON(t, windows)); err != nil {
		t.Errorf("platform os/package windows/msi: %v", err)
	}
	if _, err := cl.Enrol(context.Background(), "mse1_contract", enroltest.Name, enroltest.Platform, newCSR(t)); err != nil {
		t.Fatal(err)
	}
	sent := core.BodiesFor(enrol.EnrolPath)
	if len(sent) != 1 || len(rec.bodies) != 1 {
		t.Fatalf("requests %d, responses %d", len(sent), len(rec.bodies))
	}
	if err := spec.Validate("EnrolmentRequest", sent[0]); err != nil {
		t.Errorf("the enrol request breaks the contract: %v\n%s", err, sent[0])
	}
	if err := spec.Validate("CollectorCredentials", rec.bodies[0]); err != nil {
		t.Errorf("the fake core's credentials break the contract: %v", err)
	}

	// The schema refuses what a pre-0.10.0 client sent (no name, no
	// platform) and anything extra, so the checks above have teeth.
	for name, doc := range map[string]string{
		"no name":     `{"token":"mse1_x","csr":"x","platform":{"os":"linux","arch":"amd64","package":"deb","version":"0.4.0"}}`,
		"no platform": `{"token":"mse1_x","csr":"x","name":"c1"}`,
		"extra field": `{"token":"mse1_x","csr":"x","name":"c1","platform":{"os":"linux","arch":"amd64","package":"deb","version":"0.4.0"},"key":"x"}`,
		"bad package": `{"token":"mse1_x","csr":"x","name":"c1","platform":{"os":"linux","arch":"amd64","package":"tarball","version":"0.4.0"}}`,
	} {
		if err := spec.Validate("EnrolmentRequest", []byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
