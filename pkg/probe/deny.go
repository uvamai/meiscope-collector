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
// blocks the customer lists on the collector itself, never contacted whatever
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
	for _, raw := range strings.Split(s, ",") {
		e := strings.TrimSpace(raw)
		if strings.Contains(e, "/") {
			p, err := netip.ParsePrefix(e)
			if err != nil {
				return nil, fmt.Errorf("deny list entry %q: not a CIDR block", raw)
			}
			d.prefixes = append(d.prefixes, UnmapPrefix(p))
			continue
		}
		a, err := netip.ParseAddr(e)
		if err != nil {
			return nil, fmt.Errorf("deny list entry %q: not an address or CIDR block", raw)
		}
		if a.Zone() != "" {
			return nil, fmt.Errorf("deny list entry %q: IPv6 zones are not supported", raw)
		}
		a = a.Unmap()
		d.prefixes = append(d.prefixes, netip.PrefixFrom(a, a.BitLen()))
	}
	return d, nil
}

// String lists the entries for diagnostics.
func (d *Deny) String() string {
	parts := make([]string, len(d.prefixes))
	for i, p := range d.prefixes {
		parts[i] = p.String()
	}
	return strings.Join(parts, ",")
}

// contains reports whether a is in the deny list. IPv4-mapped and NAT64 forms
// are judged by the IPv4 address they carry, so they cannot get around an
// IPv4 entry.
func (d *Deny) contains(a netip.Addr) bool {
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
