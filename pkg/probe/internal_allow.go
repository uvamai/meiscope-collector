package probe

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// ErrNotInternalAllowed is returned when a private address is not on the
// collector's internal allow list (MEISCOPE_INTERNAL_ALLOW). It is a refusal
// made before any packet is sent, so it never becomes an observation.
var ErrNotInternalAllowed = errors.New("target refused: private address not on the collector's internal allow list")

// NotInternalAllowedError is the refusal of one or more private addresses: it
// carries the addresses so the runner can collect every refused address of a
// name for the line it offers the operator. Its Error names a single address,
// or the count of several; its NoName does not, so a metadata-only log never
// shows one.
type NotInternalAllowedError struct {
	Addrs []netip.Addr
}

func (e *NotInternalAllowedError) Error() string {
	if len(e.Addrs) == 1 {
		return fmt.Sprintf("target refused: private address %s is not on the collector's internal allow list", e.Addrs[0])
	}
	return fmt.Sprintf("target refused: %d private addresses are not on the collector's internal allow list", len(e.Addrs))
}

func (e *NotInternalAllowedError) Unwrap() error { return ErrNotInternalAllowed }

// NoName is the text of the error without the addresses, for the log in
// metadata-only mode.
func (e *NotInternalAllowedError) NoName() string { return ErrNotInternalAllowed.Error() }

// defaultPrivateRanges are the private ranges the internal allow list covers:
// 10/8, 172.16/12, 192.168/16 and fc00::/7. A private address outside these
// ranges does not exist; everything else is not gated by the list.
var defaultPrivateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

// privateRanges are the ranges in force. A test points them at loopback
// (SetInternalAllowPrivateRanges) so it can use loopback addresses as private
// ones without dialling a real private network.
var privateRanges = slices.Clone(defaultPrivateRanges)

func privatePrefixes() []netip.Prefix {
	return privateRanges
}

// SetInternalAllowPrivateRanges replaces the private ranges for the rest of
// the process; nil restores the default ranges. It exists only for tests: a
// test cannot dial a real private network, so it points the ranges at loopback
// and uses loopback addresses as private ones.
func SetInternalAllowPrivateRanges(r []netip.Prefix) {
	if r == nil {
		privateRanges = slices.Clone(defaultPrivateRanges)
		return
	}
	privateRanges = slices.Clone(r)
}

// InternalAllow is the collector's internal allow list: the private addresses
// and blocks the collector may scan. It is the counterpart of Deny: a private
// address not listed here is refused, whatever a scope says, while a public
// address is not gated by it at all.
type InternalAllow struct {
	prefixes []netip.Prefix
}

// ParseInternalAllow parses a comma-separated list of single private addresses
// (IPv4 or IPv6) and private CIDR blocks. An empty or blank string means no
// private address is scanned (nil, nil). An entry outside the private ranges,
// a block wider than /8, or something that is not an address or block is an
// error: the collector then refuses the entry rather than silently drop it.
// IPv4-mapped addresses are normalised to the IPv4 address they carry.
func ParseInternalAllow(s string) (*InternalAllow, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil //nolint:nilnil // nil means no private address is allowed
	}
	al := &InternalAllow{}
	for i, raw := range strings.Split(s, ",") {
		e := strings.TrimSpace(raw)
		var p netip.Prefix
		switch {
		case strings.Contains(e, "/"):
			parsed, err := netip.ParsePrefix(e)
			if err != nil {
				return nil, &internalAllowError{entry: i, reason: "is not a CIDR block"}
			}
			p = UnmapPrefix(parsed)
		default:
			a, err := netip.ParseAddr(e)
			if err != nil {
				return nil, &internalAllowError{entry: i, reason: "is not an address or CIDR block"}
			}
			if a.Zone() != "" {
				return nil, &internalAllowError{entry: i, reason: "has an IPv6 zone, which is not supported"}
			}
			a = a.Unmap()
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Addr().Is4() && p.Bits() < 8 {
			return nil, &internalAllowError{entry: i, reason: "is a block wider than /8"}
		}
		if !inPrivatePrefix(p) {
			return nil, &internalAllowError{entry: i, reason: "is not a private address or block"}
		}
		al.prefixes = append(al.prefixes, p)
	}
	return al, nil
}

// inPrivatePrefix reports whether p lies wholly inside one of the private
// ranges. The base address being private is not enough: a block may start in a
// private range and still reach outside it (for example 172.16.0.0/8), and
// that must be refused too.
func inPrivatePrefix(p netip.Prefix) bool {
	for _, priv := range privatePrefixes() {
		if priv.Bits() <= p.Bits() && priv.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// internalAllowError reports one entry of the internal allow list that cannot
// be understood. entry is the 0-based index of the entry, and reason says what
// is wrong without repeating the entry, so the text holds no name in any mode.
type internalAllowError struct {
	entry  int
	reason string
}

// Error names the entry number and what is wrong, never the entry itself, so a
// bad entry's content never reaches a log or the command's error, whatever the
// mode.
func (e *internalAllowError) Error() string {
	return fmt.Sprintf("the internal allow line is not valid: entry %d %s", e.entry+1, e.reason)
}

// NoName is the same text: it already holds no name.
func (e *internalAllowError) NoName() string { return e.Error() }

// String lists the entries for diagnostics.
func (al *InternalAllow) String() string {
	if al == nil {
		return ""
	}
	parts := make([]string, len(al.prefixes))
	for i, p := range al.prefixes {
		parts[i] = p.String()
	}
	return strings.Join(parts, ",")
}

// allows reports whether a may be scanned under this list. A public address
// (or loopback, link-local and the rest) is not gated: only a private address
// must be listed. IPv4-mapped and NAT64 forms are judged by the IPv4 address
// they carry, as the deny list does.
func (al *InternalAllow) allows(a netip.Addr) bool {
	if !isPrivateAddr(a) {
		return true
	}
	if al == nil {
		return false // no list: no private address is scanned
	}
	return al.inPrefixes(carriedAddr(a))
}

// Allows is the exported form of allows, for callers outside this package that
// must judge an address without connecting (the runner's dry run).
func (al *InternalAllow) Allows(a netip.Addr) bool { return al.allows(a) }

func (al *InternalAllow) inPrefixes(a netip.Addr) bool {
	for _, p := range al.prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// carriedAddr returns the address a's rules are judged by: an IPv6 zone is
// stripped, and an IPv4-mapped or NAT64 address is the IPv4 address it carries.
func carriedAddr(a netip.Addr) netip.Addr {
	a = a.WithZone("").Unmap()
	if a.Is6() && nat64Prefix.Contains(a) {
		b := a.As16()
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	return a
}

// isPrivateAddr reports whether a is a private address (10/8, 172.16/12,
// 192.168/16 or fc00::/7), judged by the address it carries.
func isPrivateAddr(a netip.Addr) bool {
	a = carriedAddr(a)
	return inPrivatePrefix(netip.PrefixFrom(a, a.BitLen()))
}
