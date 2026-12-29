package scope

import (
	"net/netip"
	"testing"
)

// TestLastAddressAndSkipped: the first and last address of a /24-or-larger
// range are skipped, and lastAddress lands on the right address.
func TestLastAddressAndSkipped(t *testing.T) {
	if got := lastAddress(netip.MustParsePrefix("10.20.0.0/24")); got != netip.MustParseAddr("10.20.0.255") {
		t.Fatalf("last of /24: got %v", got)
	}
	if got := lastAddress(netip.MustParsePrefix("10.20.0.0/23")); got != netip.MustParseAddr("10.20.1.255") {
		t.Fatalf("last of /23: got %v", got)
	}
	if got := lastAddress(netip.MustParsePrefix("10.20.0.7/32")); got != netip.MustParseAddr("10.20.0.7") {
		t.Fatalf("last of /32: got %v", got)
	}
	skipped := skippedAddresses([]netip.Prefix{
		netip.MustParsePrefix("10.20.0.0/24"),
		netip.MustParsePrefix("10.20.1.0/28"),
	})
	if !skipped[netip.MustParseAddr("10.20.0.0")] || !skipped[netip.MustParseAddr("10.20.0.255")] {
		t.Fatalf("a /24's first and last are not skipped: %v", skipped)
	}
	// A /28 is smaller than /24: every address is tried, none skipped.
	if skipped[netip.MustParseAddr("10.20.1.0")] || skipped[netip.MustParseAddr("10.20.1.15")] {
		t.Fatalf("a /28 has no skipped addresses: %v", skipped)
	}
}
