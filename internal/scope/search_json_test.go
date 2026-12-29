package scope

import (
	"net/netip"
	"testing"
)

// TestCoveredByAny: a range must lie wholly inside the union of the blocks,
// not inside one block alone.
func TestCoveredByAny(t *testing.T) {
	p := netip.MustParsePrefix("10.20.0.0/23")
	two := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24"), netip.MustParsePrefix("10.20.1.0/24")}
	if !coveredByAny(p, two) {
		t.Fatalf("a /23 covered by two /24s: not covered")
	}
	half := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}
	if coveredByAny(p, half) {
		t.Fatalf("a /23 only half covered: reported covered")
	}
	if coveredByAny(p, nil) {
		t.Fatalf("an empty list covers nothing")
	}
}
