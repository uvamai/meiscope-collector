package scope

import (
	"net/netip"
	"strings"
	"testing"
)

// TestSearchHashedRemainderWideRangeSecondBlock: a /23 whose second /24 keeps
// only 7 addresses (the exclusions leave 10.20.1.248..254, and .255 is the
// skipped last address of the /23) is refused, so the hashing rule checks
// every /24 of a wide range, not only the first.
func TestSearchHashedRemainderWideRangeSecondBlock(t *testing.T) {
	p := netip.MustParsePrefix
	ex := []netip.Prefix{p("10.20.1.0/25"), p("10.20.1.128/26"), p("10.20.1.192/27"), p("10.20.1.224/28"), p("10.20.1.240/29")}
	if !checkHashedRemainder([]netip.Prefix{p("10.20.0.0/23")}, ex, true) {
		t.Fatal("7 addresses left in the second /24 of a /23: not refused")
	}
}

// TestSearchRefusalHidesDenyNameAndRange: a search that excludes a name or
// asks for a non-CIDR range is refused, and the refusal names neither the
// name nor the range.
func TestSearchRefusalHidesDenyNameAndRange(t *testing.T) {
	s := validSearchScope()
	s.Policy.Deny = []string{"name.example.test"}
	if err := s.validate(); err == nil || strings.Contains(err.Error(), "name.example") {
		t.Fatal(err)
	}
	s = validSearchScope()
	s.Search.Ranges = []string{"10.20.7.14"}
	if err := s.validate(); err == nil || strings.Contains(err.Error(), "10.20.7.14") {
		t.Fatal(err)
	}
}
