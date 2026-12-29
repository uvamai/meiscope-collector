package probe

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// ErrDenied is returned when an address is on the collector's internal deny
// list (MEISCOPE_INTERNAL_DENY). It is a refusal made before any packet is
// sent, so it never becomes an observation.
var ErrDenied = errors.New("target refused: on the collector's deny list")

// Deny is the collector's internal deny list: single addresses and CIDR
// blocks the customer lists on the collector itself, never scanned whatever
// a scope or allow list says. It is checked at connect time, against the
// address name resolution produced, and again at dial time.
type Deny struct {
	prefixes []netip.Prefix
}

// ParseDeny parses a comma-separated list of single addresses (IPv4 or IPv6)
// and CIDR blocks. An empty or blank string means no extra rule (nil, nil).
// Any entry that is not an address or a block is an error: the collector then
// refuses to scan rather than silently drop an exclusion. IPv4-mapped
// addresses are normalised to the IPv4 address they carry.
func ParseDeny(s string) (*Deny, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil //nolint:nilnil // nil means no deny list configured
	}
	d := &Deny{}
	for i, raw := range strings.Split(s, ",") {
		e := strings.TrimSpace(raw)
		if strings.Contains(e, "/") {
			p, err := netip.ParsePrefix(e)
			if err != nil {
				return nil, &denyError{entry: i, reason: "is not a CIDR block"}
			}
			d.prefixes = append(d.prefixes, UnmapPrefix(p))
			continue
		}
		a, err := netip.ParseAddr(e)
		if err != nil {
			return nil, &denyError{entry: i, reason: "is not an address or CIDR block"}
		}
		if a.Zone() != "" {
			return nil, &denyError{entry: i, reason: "has an IPv6 zone, which is not supported"}
		}
		a = a.Unmap()
		d.prefixes = append(d.prefixes, netip.PrefixFrom(a, a.BitLen()))
	}
	return d, nil
}

// denyError reports one entry of the internal deny list that cannot be
// understood. entry is the 0-based index of the entry, and reason says what is
// wrong without repeating the entry, so the text holds no name in any mode.
type denyError struct {
	entry  int
	reason string
}

// Error names the entry number and what is wrong, never the entry itself, so
// a bad entry's content never reaches a log or the command's error, whatever
// the mode.
func (e *denyError) Error() string {
	return fmt.Sprintf("the internal deny line is not valid: entry %d %s", e.entry+1, e.reason)
}

// NoName is the same text: it already holds no name.
func (e *denyError) NoName() string { return e.Error() }

// String lists the entries for diagnostics.
func (d *Deny) String() string {
	parts := make([]string, len(d.prefixes))
	for i, p := range d.prefixes {
		parts[i] = p.String()
	}
	return strings.Join(parts, ",")
}

// Contains reports whether a is in the deny list. IPv4-mapped and NAT64 forms
// are judged by the IPv4 address they carry, so they cannot get around an
// IPv4 entry.
func (d *Deny) Contains(a netip.Addr) bool {
	if d == nil {
		return false
	}
	a = a.WithZone("").Unmap()
	if a.Is6() && nat64Prefix.Contains(a) {
		b := a.As16()
		embedded := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		if d.inPrefixes(embedded) {
			return true
		}
	}
	return d.inPrefixes(a)
}

func (d *Deny) inPrefixes(a netip.Addr) bool {
	for _, p := range d.prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Prefixes returns the deny list's blocks, as a copy: a caller that must
// judge a whole range (the search lines check) reads them without changing
// the list.
func (d *Deny) Prefixes() []netip.Prefix {
	if d == nil {
		return nil
	}
	return append([]netip.Prefix(nil), d.prefixes...)
}
