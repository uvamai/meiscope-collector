package submit_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

func searchObservation() submit.Observation {
	return submit.Observation{
		Target:     submit.Target{Kind: submit.KindHostPortSNI, Host: "10.0.0.1", Port: 443},
		Method:     submit.MethodProbe,
		ObservedAt: time.Date(2027, 1, 1, 8, 0, 0, 0, time.UTC),
		Outcome:    submit.OutcomeRefused,
		Origin:     submit.OriginSearch,
	}
}

// TestOriginEncoding: origin is sent as "search" for a search attempt and is
// absent from every other observation.
func TestOriginEncoding(t *testing.T) {
	b, err := json.Marshal(searchObservation())
	if err != nil || !strings.Contains(string(b), `"origin":"search"`) {
		t.Fatalf("search observation: %s, %v", b, err)
	}
	b, err = json.Marshal(ctObservation(0))
	if err != nil || strings.Contains(string(b), "origin") {
		t.Fatalf("ordinary observation names origin: %s, %v", b, err)
	}
}

// TestSubmitRefusesBadOrigin: an origin other than "search", or "search" on
// anything but a probe of a host_port_sni target, is not sent; a correct one
// passes the check.
func TestSubmitRefusesBadOrigin(t *testing.T) {
	if err := submit.CheckObservations([]submit.Observation{searchObservation()}); err != nil {
		t.Fatalf("a correct search observation was refused: %v", err)
	}
	core := newCore(t)
	cl, err := submit.New(core.URL, core.Client(), privacy.Full())
	if err != nil {
		t.Fatal(err)
	}
	other := searchObservation()
	other.Origin = "scan"
	ct := ctObservation(1)
	ct.Origin = submit.OriginSearch
	adapter := searchObservation()
	adapter.Method = submit.MethodAdapter
	for name, bad := range map[string]submit.Observation{"other word": other, "ct observation": ct, "not a probe": adapter} {
		_, err := cl.Submit(context.Background(), []submit.Observation{ctObservation(0), bad})
		if !errors.Is(err, submit.ErrBadOrigin) || !strings.Contains(err.Error(), "observation 1") {
			t.Errorf("%s: err %v, want ErrBadOrigin for observation 1", name, err)
		}
	}
	if n := len(core.Accepted()) + len(core.Rejected()); n != 0 {
		t.Fatalf("%d observations reached the core, want none", n)
	}
}
