package privateranges

import (
	"net/netip"
	"testing"
)

// TestSetForTestRefusesEmptyList: an empty list would switch the whole
// internal allow check off, so SetForTest refuses it; nil restores the
// defaults.
func TestSetForTestRefusesEmptyList(t *testing.T) {
	SetForTest([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
	if got := InForce(); len(got) != 1 || got[0] != netip.MustParsePrefix("127.0.0.0/8") {
		t.Fatalf("InForce after SetForTest: %v", got)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("an empty list was accepted; it would switch the internal allow check off")
		}
		SetForTest(nil) // restore the defaults for later tests
	}()
	SetForTest([]netip.Prefix{})
}

// TestSetForTestRestoresDefaults: nil puts the default private ranges back.
func TestSetForTestRestoresDefaults(t *testing.T) {
	SetForTest([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
	SetForTest(nil)
	if got := InForce(); len(got) != len(defaultRanges) {
		t.Fatalf("InForce after restore: %v, want the %d default ranges", got, len(defaultRanges))
	}
}
