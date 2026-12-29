// Package search runs the address-range form of a scope (a "search"): the
// deterministic random order, the position file, the baselines and silences,
// the shared pacing, the trial and the health check. It is reachable only from
// its tests and from the internal function the schedule will later call; a
// search order is still refused at verification (scope.ErrSearchNotSupported),
// and the search itself is switched on by later work.
package search

import (
	"bytes"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"maps"
	"net/netip"
	"slices"
)

// NewSecret returns a fresh 32-byte secret from crypto/rand. Every search gets
// a new one.
func NewSecret() ([32]byte, error) {
	var s [32]byte
	_, err := cryptorand.Read(s[:])
	return s, err
}

// NetworkOf is the rate-limit key of a: its /24 (IPv4) or /64 (IPv6). It is
// the same rule the runner's pacer uses, so an address and its rate block line
// up.
func NetworkOf(a netip.Addr) netip.Prefix {
	a = a.Unmap()
	bits := 64
	if a.Is4() {
		bits = 24
	}
	p, _ := a.Prefix(bits)
	return p
}

// Addresses returns the addresses a search tries, sorted: every address of the
// ranges that is not excluded, and not the first or last address of a range of
// /24 or larger (those are usually no hosts). A range narrower than /24 is
// often part of a larger network, so all of its addresses are tried.
func Addresses(ranges, exclusions []netip.Prefix) []netip.Addr {
	skipped := skippedAddresses(ranges)
	var out []netip.Addr
	for _, p := range ranges {
		n := 1 << (32 - p.Bits())
		for a, i := p.Addr(), 0; i < n; i++ {
			if !skipped[a] && !inAny(a, exclusions) {
				out = append(out, a)
			}
			a = a.Next()
		}
	}
	slices.SortFunc(out, func(x, y netip.Addr) int { return x.Compare(y) })
	return out
}

// Order is the deterministic random order of one search: the addresses grouped
// by the /24 the rate applies to, sorted within a block by HMAC-SHA256(secret,
// address), visited in rounds that take the next place of every block in a
// fresh random block order, empty places skipped. The same secret always gives
// the same order, also after an update of the collector or of Go.
type Order struct {
	secret [32]byte
	blocks []block
	// longest is the length of the longest block after padding.
	longest int
	// addrs is the flattened address order for one pass over one port, empty
	// places skipped.
	addrs []netip.Addr
}

type block struct {
	prefix netip.Prefix // the /24
	// addrs holds the addresses and empty places of the block, sorted together
	// by their keys, up to the longest block; an invalid address is an empty
	// place.
	addrs []netip.Addr
}

// keyed is one element of a block while it is sorted: its sort key and, for a
// real address, the address itself.
type keyed struct {
	key []byte
	a   netip.Addr
}

// NewOrder builds the random order over addrs. Every port uses the same order.
func NewOrder(secret [32]byte, addrs []netip.Addr) *Order {
	byBlock := map[netip.Prefix][]netip.Addr{}
	longest := 0
	for _, a := range addrs {
		p := NetworkOf(a)
		byBlock[p] = append(byBlock[p], a)
		if len(byBlock[p]) > longest {
			longest = len(byBlock[p])
		}
	}
	prefixes := slices.Collect(maps.Keys(byBlock))
	slices.SortFunc(prefixes, func(x, y netip.Prefix) int { return x.Addr().Compare(y.Addr()) })
	o := &Order{secret: secret, longest: longest}
	for _, p := range prefixes {
		blockAddrs := byBlock[p]
		// Pad and sort together: every empty place of a short block gets its
		// own key, HMAC(secret, block, number of the empty place), so the
		// empty places are spread through the order and the order must not
		// show which block is short.
		ks := make([]keyed, 0, longest)
		for _, a := range blockAddrs {
			ks = append(ks, keyed{key: hmacAddr(secret, a), a: a})
		}
		for j := len(blockAddrs); j < longest; j++ {
			ks = append(ks, keyed{key: hmacEmpty(secret, p, j-len(blockAddrs))})
		}
		slices.SortFunc(ks, func(x, y keyed) int { return bytes.Compare(x.key, y.key) })
		sorted := make([]netip.Addr, 0, longest)
		for _, k := range ks {
			sorted = append(sorted, k.a)
		}
		o.blocks = append(o.blocks, block{prefix: p, addrs: sorted})
	}
	for round := range longest {
		for _, i := range o.blockOrder(round) {
			if a := o.blocks[i].addrs[round]; a.IsValid() {
				o.addrs = append(o.addrs, a)
			}
		}
	}
	return o
}

// Addresses returns the ordered addresses for one pass over one port. The next
// contact with a device therefore normally comes a whole pass later.
func (o *Order) Addresses() []netip.Addr { return o.addrs }

// hmacAddr is HMAC-SHA256(secret, tag, address). The tag keeps the key of an
// address apart from the key of an empty place. The address enters as its four
// bytes, so the order cannot depend on how an address is written.
func hmacAddr(secret [32]byte, a netip.Addr) []byte {
	h := hmac.New(sha256.New, secret[:])
	h.Write([]byte{0x01})
	b := a.Unmap().As4()
	h.Write(b[:])
	return h.Sum(nil)
}

// hmacEmpty is the key of the j-th empty place of a block: HMAC-SHA256(secret,
// tag, block, number of the place). Its own number spreads the empty places;
// the tag keeps it apart from an address key.
func hmacEmpty(secret [32]byte, p netip.Prefix, j int) []byte {
	h := hmac.New(sha256.New, secret[:])
	h.Write([]byte{0x00})
	b := p.Addr().Unmap().As4()
	h.Write(b[:])
	var num [4]byte
	binary.BigEndian.PutUint32(num[:], uint32(j)) //nolint:gosec // G115: j is never negative and below 65536
	h.Write(num[:])
	return h.Sum(nil)
}

// blockOrder is the block order of one round: the block indices sorted by
// HMAC-SHA256(secret, round, block), so the same secret gives the same order
// (also after an update of Go) but neighbouring blocks are not always visited
// in the same order.
func (o *Order) blockOrder(round int) []int {
	idx := make([]int, len(o.blocks))
	for i := range idx {
		idx[i] = i
	}
	slices.SortFunc(idx, func(a, b int) int {
		return bytes.Compare(blockKey(o.secret, round, a), blockKey(o.secret, round, b))
	})
	return idx
}

// blockKey is HMAC-SHA256(secret, round, block), the sort key of one block in
// one round. It does not depend on Go's random package.
func blockKey(secret [32]byte, round, block int) []byte {
	h := hmac.New(sha256.New, secret[:])
	var b [12]byte
	binary.BigEndian.PutUint64(b[:8], uint64(round)) //nolint:gosec // G115: round is never negative
	binary.BigEndian.PutUint32(b[8:], uint32(block)) //nolint:gosec // G115: block is never negative
	h.Write(b[:])
	return h.Sum(nil)
}

// skippedAddresses returns the first and last address of every range of /24 or
// larger, which a search never tries.
func skippedAddresses(ranges []netip.Prefix) map[netip.Addr]bool {
	skipped := map[netip.Addr]bool{}
	for _, p := range ranges {
		if p.Bits() <= 24 {
			skipped[p.Addr()] = true
			skipped[lastAddress(p)] = true
		}
	}
	return skipped
}

// lastAddress is the last IPv4 address of the prefix p.
func lastAddress(p netip.Prefix) netip.Addr {
	a := p.Addr().As4()
	mask := uint32(1)<<(32-p.Bits()) - 1
	u := binary.BigEndian.Uint32(a[:]) | mask
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], u)
	return netip.AddrFrom4(out)
}

func inAny(a netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
