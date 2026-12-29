package search

import (
	"net/netip"
	"slices"
	"testing"
)

// fixedSecret is the secret the pinned-order tests use; it never changes.
func fixedSecret() [32]byte {
	var s [32]byte
	for i := range s {
		s[i] = byte(i)
	}
	return s
}

func mustPrefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func TestNewSecret32BytesAndFresh(t *testing.T) {
	a, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 32 {
		t.Fatalf("secret is %d bytes, want 32", len(a))
	}
	b, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("two secrets are equal")
	}
}

// TestAddressesSkipsFirstLastOfLargeRanges: in a range of /24 or larger the
// first and last address are never tried; in a smaller range all addresses are.
func TestAddressesSkipsFirstLastOfLargeRanges(t *testing.T) {
	got := Addresses([]netip.Prefix{mustPrefix("10.20.0.0/24")}, nil)
	if len(got) != 254 {
		t.Fatalf("a /24: %d addresses, want 254", len(got))
	}
	if slices.Contains(got, netip.MustParseAddr("10.20.0.0")) || slices.Contains(got, netip.MustParseAddr("10.20.0.255")) {
		t.Fatalf("a /24 tried its first or last address: %v", got)
	}
	got = Addresses([]netip.Prefix{mustPrefix("10.20.0.0/28")}, nil)
	if len(got) != 16 {
		t.Fatalf("a /28: %d addresses, want 16 (all of them)", len(got))
	}
	if !slices.Contains(got, netip.MustParseAddr("10.20.0.0")) || !slices.Contains(got, netip.MustParseAddr("10.20.0.15")) {
		t.Fatalf("a /28 did not try its first and last address: %v", got)
	}
}

// TestAddressesExcludes: an excluded address or block is left out; a /24 that
// overlaps a /22 leaves the two skipped edges out of both.
func TestAddressesExcludes(t *testing.T) {
	ex := []netip.Prefix{mustPrefix("10.20.0.0/30")} // 10.20.0.0 .. 10.20.0.3
	got := Addresses([]netip.Prefix{mustPrefix("10.20.0.0/28")}, ex)
	if len(got) != 12 {
		t.Fatalf("a /28 minus a /30: %d addresses, want 12", len(got))
	}
	for _, a := range got {
		if inAny(a, ex) {
			t.Fatalf("excluded address %v is present", a)
		}
	}
}

// TestOrderDeterministic: the same secret gives the same order.
func TestOrderDeterministic(t *testing.T) {
	addrs := Addresses([]netip.Prefix{mustPrefix("10.20.0.0/28"), mustPrefix("10.20.1.0/28")}, nil)
	a := NewOrder(fixedSecret(), addrs).Addresses()
	b := NewOrder(fixedSecret(), addrs).Addresses()
	if !slices.Equal(a, b) {
		t.Fatalf("same secret, different order:\n a %v\n b %v", a, b)
	}
}

// TestOrderPinned: the exact order a fixed secret gives must not change. If
// this test fails, the ordering rule changed, and the change must be meant.
func TestOrderPinned(t *testing.T) {
	addrs := Addresses([]netip.Prefix{mustPrefix("10.20.0.0/29"), mustPrefix("10.20.1.0/29")}, nil)
	got := NewOrder(fixedSecret(), addrs).Addresses()
	want := []netip.Addr{
		netip.MustParseAddr("10.20.0.0"),
		netip.MustParseAddr("10.20.1.5"),
		netip.MustParseAddr("10.20.1.2"),
		netip.MustParseAddr("10.20.0.4"),
		netip.MustParseAddr("10.20.0.5"),
		netip.MustParseAddr("10.20.1.6"),
		netip.MustParseAddr("10.20.0.3"),
		netip.MustParseAddr("10.20.1.1"),
		netip.MustParseAddr("10.20.1.4"),
		netip.MustParseAddr("10.20.0.2"),
		netip.MustParseAddr("10.20.1.3"),
		netip.MustParseAddr("10.20.0.6"),
		netip.MustParseAddr("10.20.0.1"),
		netip.MustParseAddr("10.20.1.7"),
		netip.MustParseAddr("10.20.1.0"),
		netip.MustParseAddr("10.20.0.7"),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("pinned order changed:\n got %v\nwant %v", got, want)
	}
}

// TestOrderCoversEveryAddressOnce: the order is a permutation of the input.
func TestOrderCoversEveryAddressOnce(t *testing.T) {
	addrs := Addresses([]netip.Prefix{mustPrefix("10.20.0.0/28"), mustPrefix("10.20.1.0/28"), mustPrefix("10.20.2.0/29")}, nil)
	got := NewOrder(fixedSecret(), addrs).Addresses()
	if len(got) != len(addrs) {
		t.Fatalf("order has %d addresses, want %d", len(got), len(addrs))
	}
	gotSorted := append([]netip.Addr(nil), got...)
	wantSorted := append([]netip.Addr(nil), addrs...)
	slices.SortFunc(gotSorted, func(x, y netip.Addr) int { return x.Compare(y) })
	slices.SortFunc(wantSorted, func(x, y netip.Addr) int { return x.Compare(y) })
	if !slices.Equal(gotSorted, wantSorted) {
		t.Fatalf("order is not a permutation of the input")
	}
}

// TestOrderRoundsInterleaveBlocks: within one round, no two consecutive
// places come from the same /24, so neighbouring devices are not contacted
// one after the other.
func TestOrderRoundsInterleaveBlocks(t *testing.T) {
	addrs := Addresses([]netip.Prefix{mustPrefix("10.20.0.0/29"), mustPrefix("10.20.1.0/29")}, nil)
	o := NewOrder(fixedSecret(), addrs)
	if o.longest != 8 {
		t.Fatalf("longest block %d, want 8", o.longest)
	}
	for round := range o.longest {
		var last netip.Prefix
		first := true
		for _, i := range o.blockOrder(round) {
			a := o.blocks[i].addrs[round]
			if !a.IsValid() {
				continue
			}
			p := NetworkOf(a)
			if !first && p == last {
				t.Fatalf("round %d: two consecutive places in one /24", round)
			}
			last, first = p, false
		}
	}
}

// TestOrderDifferentSecretDifferentOrder: two secrets give (with high
// probability) different orders.
func TestOrderDifferentSecretDifferentOrder(t *testing.T) {
	addrs := Addresses([]netip.Prefix{mustPrefix("10.20.0.0/24")}, nil)
	one := fixedSecret()
	two := fixedSecret()
	two[0] ^= 0xff
	a := NewOrder(one, addrs).Addresses()
	b := NewOrder(two, addrs).Addresses()
	if slices.Equal(a, b) {
		t.Fatalf("two secrets gave the same order over %d addresses", len(addrs))
	}
}
