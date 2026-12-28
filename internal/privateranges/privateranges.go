// Package privateranges holds the private ranges the probe's internal allow
// list covers: 10/8, 172.16/12, 192.168/16 and fc00::/7. A private address
// outside these ranges does not exist; everything else is not gated by the
// list.
//
// The ranges are replaced only by tests (SetForTest), which point them at
// loopback so a test never dials a real private network; the probe reads them
// with InForce. Nothing in the program calls SetForTest.
package privateranges

import (
	"net/netip"
	"slices"
)

var defaultRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

// current are the ranges in force.
var current = slices.Clone(defaultRanges)

// InForce returns the private ranges in force.
func InForce() []netip.Prefix { return current }

// SetForTest replaces the private ranges for the rest of the process; nil
// restores the default ranges. An empty list is refused: it would switch the
// whole internal allow check off, and no test needs it. Only tests call it.
func SetForTest(r []netip.Prefix) {
	if r == nil {
		current = slices.Clone(defaultRanges)
		return
	}
	if len(r) == 0 {
		panic("privateranges: an empty list would switch the internal allow check off")
	}
	current = slices.Clone(r)
}
