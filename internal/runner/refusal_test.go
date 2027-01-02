package runner

import (
	"net/netip"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/health"
	"github.com/uvamai/meiscope-collector/pkg/probe"
)

// TestRefusalNamesTheReason: the runner names why its own settings refuse an
// address, in the words of the health report and in the probe's order (the
// always-refused block over the deny list over the allow list), and the
// search's dialer says the same. A dialer that was not built refuses all.
func TestRefusalNamesTheReason(t *testing.T) {
	deny, err := probe.ParseDeny("10.1.2.3,169.254.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	allow, err := probe.ParseInternalAllow("10.1.2.0/24")
	if err != nil {
		t.Fatal(err)
	}
	r := New(Options{Deny: deny, InternalAllow: allow})
	d := r.SearchDialer(time.Second)
	for addr, want := range map[string]string{
		"10.1.2.4":        "",
		"10.1.2.3":        health.ReasonDenied,
		"10.1.3.1":        health.ReasonNotInAllow,
		"169.254.169.254": health.ReasonAlwaysRefused, // on the deny list too
	} {
		a := netip.MustParseAddr(addr)
		if got := r.Refusal(a); got != want {
			t.Errorf("Refusal(%s) = %q, want %q", addr, got, want)
		}
		if got := d.Refusal(a); got != want {
			t.Errorf("SearchDialer.Refusal(%s) = %q, want %q", addr, got, want)
		}
		if got := r.wouldRefuse(a); got != (want != "") {
			t.Errorf("wouldRefuse(%s) = %v", addr, got)
		}
	}
	var none *SearchDialer
	if got := none.Refusal(netip.MustParseAddr("10.1.2.4")); got == "" {
		t.Error("a dialer that was not built allows an address")
	}
}
