package scope

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/health"
)

// lines is a fake of the collector's settings: deny holds 10.20.1.0/24 and
// 10.9.9.9, 10.20.3.0/25 is always refused (as a test stand-in), and only
// 10.20.0.0/16 is allowed.
func lines(a netip.Addr) string {
	switch {
	case netip.MustParsePrefix("10.20.3.0/25").Contains(a):
		return health.ReasonAlwaysRefused
	case netip.MustParsePrefix("10.20.1.0/24").Contains(a), a == netip.MustParseAddr("10.9.9.9"):
		return health.ReasonDenied
	case !netip.MustParsePrefix("10.20.0.0/16").Contains(a):
		return health.ReasonNotInAllow
	}
	return ""
}

// TestNotContactedTargets: a literal address the settings refuse is listed at
// its position with its reason; an allowed one and a name are not.
func TestNotContactedTargets(t *testing.T) {
	sc := Scope{ID: "s", Version: 7, Targets: []Target{
		{Host: "10.20.0.5", Port: 443},
		{Host: "10.9.9.9", Port: 443},
		{Host: "ldap.example.test", Port: 636},
		{Host: "10.30.0.1", Port: 443},
	}}
	got := sc.NotContacted(lines)
	want := []health.Refused{{Position: 1, Reason: health.ReasonDenied}, {Position: 3, Reason: health.ReasonNotInAllow}}
	if got.ScopeID != "s" || got.Version != 7 || got.Total != 2 || !slices.Equal(got.Refused, want) {
		t.Fatalf("NotContacted = %+v", got)
	}
	if n := sc.NotContacted(nil); n.Total != 0 || len(n.Refused) != 0 {
		t.Fatalf("without settings: %+v", n)
	}
}

// TestNotContactedSearchRanges: a range counts only when every address the
// search tries there is refused. Its first and last address are never tried,
// an address the order excludes is the order's choice, and the reason is the
// one most addresses have.
func TestNotContactedSearchRanges(t *testing.T) {
	sc := validSearchScope()
	sc.Search.Ranges = []string{
		"10.20.0.0/24", // allowed
		"10.20.1.0/24", // denied
		"10.20.2.0/24", // allowed, but the order excludes all of it
		"10.20.3.0/24", // half always refused, half allowed
		"10.30.0.0/24", // not in allow
		"10.20.4.0/31", // allowed except 10.20.4.0, which the order excludes
	}
	sc.Policy.Deny = []string{"10.20.2.0/24", "10.20.4.0"}
	got := sc.NotContacted(lines)
	want := []health.Refused{{Position: 1, Reason: health.ReasonDenied}, {Position: 4, Reason: health.ReasonNotInAllow}}
	if got.Total != 2 || !slices.Equal(got.Refused, want) {
		t.Fatalf("NotContacted = %+v", got)
	}

	// A range of mixed reasons takes the reason of most of its addresses.
	sc.Search.Ranges = []string{"10.20.3.0/24"}
	sc.Policy.Deny = nil
	mixed := func(a netip.Addr) string {
		if a.As4()[3] < 100 {
			return health.ReasonNotInAllow
		}
		return health.ReasonDenied
	}
	if got := sc.NotContacted(mixed); !slices.Equal(got.Refused, []health.Refused{{Position: 0, Reason: health.ReasonDenied}}) {
		t.Fatalf("mixed reasons: %+v", got)
	}
	// On a tie the probe's order decides: always refused first.
	tie := func(a netip.Addr) string {
		if a.As4()[3]%2 == 0 {
			return health.ReasonNotInAllow
		}
		return health.ReasonAlwaysRefused
	}
	if got := sc.NotContacted(tie); !slices.Equal(got.Refused, []health.Refused{{Position: 0, Reason: health.ReasonAlwaysRefused}}) {
		t.Fatalf("tie: %+v", got)
	}
}
