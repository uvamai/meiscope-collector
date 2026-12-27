package submit_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/submit"
	"github.com/uvamai/meiscope-collector/internal/submit/submittest"
)

// TestWithheldIsOnlyTheCoresSwitch: only invalid_target with the prefix the
// contract names is withheld; the core's exact text is, and every other
// rejection, its other uses of invalid_target included, is final. So is that text
// for an observation the switch does not concern.
func TestWithheldIsOnlyTheCoresSwitch(t *testing.T) {
	file := fileObservation()
	if !(submit.Rejection{Code: "invalid_target", Message: submittest.LocalStoreDisabledMessage}).Withheld(&file) {
		t.Error("the core's own text is not recognised")
	}
	for _, code := range append([]string{"", "a_newer_code"}, submit.RejectionCodes...) {
		if code != "invalid_target" && (submit.Rejection{Code: code, Message: submittest.LocalStoreDisabledMessage}).Withheld(&file) {
			t.Errorf("code %q is withheld", code)
		}
	}
	for _, msg := range []string{
		"", "local_store_disabled", "local_store_disabled_by_policy: x", "adapter: local_store_disabled: x", "Local_store_disabled: x",
		"host_not_masked: the tenant is in metadata-only mode: host and sni must be hashed (h1:<base32 HMAC-SHA-256>)",
		"a file target needs a path",
	} {
		if (submit.Rejection{Code: "invalid_target", Message: msg}).Withheld(&file) {
			t.Errorf("message %q is withheld", msg)
		}
	}
	// Adapter evidence alone is enough, whatever the target kind.
	cloud := cloudObservation()
	if !(submit.Rejection{Code: "invalid_target", Message: submittest.LocalStoreDisabledMessage}).Withheld(&cloud) {
		t.Error("an observation with adapter evidence that is neither store nor file is not withheld")
	}
	if local, others := submit.SplitLocalStore([]submit.Observation{cloud}); len(local) != 1 || len(others) != 0 {
		t.Errorf("split: local %d, others %d", len(local), len(others))
	}
	entry := ctObservation(0)
	probe := submit.Observation{Target: submit.Target{Kind: submit.KindHostPortSNI, Host: "web01.example.test", Port: 443}, Method: submit.MethodProbe}
	for _, o := range []submit.Observation{entry, probe} {
		if (submit.Rejection{Code: "invalid_target", Message: submittest.LocalStoreDisabledMessage}).Withheld(&o) {
			t.Errorf("a %s observation is withheld", o.Method)
		}
	}
	// The contract still promises the prefix.
	spec, err := os.ReadFile(submittest.VendoredSpecPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(spec), `starting "`+submit.LocalStoreDisabled+`:"`) {
		t.Error("the contract no longer names the prefix")
	}
}

// TestSubmitCountsWithheld: the client names the reason and counts it, for
// every shape the core's switch covers and for no other.
func TestSubmitCountsWithheld(t *testing.T) {
	core := contractCore(t)
	core.SetLocalStore(false)
	cl, _ := submit.New(core.URL, core.Client(), privacy.Full())
	file := submit.Observation{
		Target: submit.Target{Kind: submit.KindFile, Host: "app01.example.test", Path: "/opt/a.jks"}, Method: submit.MethodAdapter,
		ObservedAt: t0, Outcome: submit.OutcomeReached,
		Adapter: &submit.AdapterEvidence{Source: "osquery", File: &submit.FileDigest{SHA256: strings.Repeat("0a", 32)}},
	}
	store := submit.Observation{
		Target: submit.Target{Kind: submit.KindStore, Host: "app01.example.test", Store: "posix/a"}, Method: submit.MethodAdapter,
		ObservedAt: t0, Outcome: submit.OutcomeCertSeen,
		Adapter: &submit.AdapterEvidence{Source: "osquery", Certificate: &submit.CertificateMetadata{SHA1: strings.Repeat("0a", 20)}},
	}
	invalid := file
	invalid.Target.Port = 443
	obs := []submit.Observation{ctObservation(0), file, store, invalid}
	res, err := cl.Submit(context.Background(), obs)
	if err != nil || res.Accepted != 1 || res.Withheld() != 2 || len(res.Rejected) != 3 ||
		res.Reasons[submit.LocalStoreDisabled] != 2 || res.Reasons["invalid_target"] != 1 {
		t.Fatalf("%+v, %v; core errors %v", res, err, core.Errors())
	}
	local, others := submit.SplitLocalStore(obs)
	if len(local) != 3 || len(others) != 1 || others[0].Method != submit.MethodCT {
		t.Fatalf("local %+v, others %+v", local, others)
	}
}
