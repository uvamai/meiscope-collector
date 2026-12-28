package scope

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
)

// Search is the address-range form of a scope: private IPv4 ranges and a port
// list, in place of the explicit target list. A scope carries either Targets
// or a Search, never both. Every search order is checked here and then refused:
// no search runs yet.
type Search struct {
	// Ranges are the private IPv4 blocks to search, each /16 to /32.
	Ranges []string `json:"ranges"`
	// Ports are the TCP ports to probe: at most MaxSearchPorts, none blocked
	// for searches.
	Ports []int `json:"ports"`
	// MaxPerSecond is the total rate the order asks for; it is checked when a
	// search runs.
	MaxPerSecond int `json:"max_per_second"`
}

// Limits the collector enforces for a search, whatever a scope asks for.
const (
	MaxSearchRanges         = 32
	MaxSearchAddresses      = 65536
	MaxSearchPorts          = 16
	MaxSearchAttempts       = 262144
	MaxSearchesPerCollector = 1
	MinSearchInterval       = 24 * 3600
)

// ErrSearchNotSupported is returned for a search order whose checks all pass:
// the order is checked and then refused, until a search can run.
var ErrSearchNotSupported = errors.New("search orders are not supported in this version")

// privateSearchPrefixes are the IPv4 ranges a search may cover.
var privateSearchPrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

// blockedSearchPorts are the ports a search cannot probe: printers, industrial
// controllers, building and medical equipment and serial adapters can react
// badly to an unexpected connection. The list is sorted for binary search.
var blockedSearchPorts = []int{
	23,
	102, 104,
	502, 515, 631, 789,
	1911, 1962, 2222, 2404, 2455, 2575, 2761, 2762,
	3671,
	4001, 4002, 4003, 4004, 4005, 4006, 4007, 4008, 4009, 4010,
	4840, 4843, 4911, 5006, 5007, 5094,
	9100, 9101, 9102, 9103, 9104, 9105, 9106, 9107,
	9600, 10001, 11112, 11740,
	18245, 18246, 19998, 19999, 20000, 20547,
	44818, 47808,
}

func isBlockedSearchPort(p int) bool {
	_, ok := slices.BinarySearch(blockedSearchPorts, p)
	return ok
}

// hashing is false until host-name hashing is released; the smallest-size rule
// below is checked only when it is true.
const hashing = false

// minHashedRemainderPerBlock is how many addresses must stay in a /24 block
// after exclusions when host-name hashing is on (a /28 has 16).
const minHashedRemainderPerBlock = 14

// validateSearch checks a search order and, if every check passes, refuses it
// with ErrSearchNotSupported. One violation refuses the whole order; a scope
// that carries a search and explicit targets, or a reserved name, is refused
// before this runs.
func validateSearch(sc *Scope) error {
	if len(sc.Targets) > 0 {
		return bad("a search and explicit targets cannot both be set")
	}
	if len(sc.NamesByIP) > 0 {
		return bad("names_by_ip cannot be set on a search")
	}
	if sc.Policy.DryRun {
		return bad("a search cannot be a dry run")
	}
	prefixes, addresses, err := searchRanges(sc.Search.Ranges)
	if err != nil {
		return err
	}
	if err := searchPorts(sc.Search.Ports); err != nil {
		return err
	}
	if addresses*uint64(len(sc.Search.Ports)) > MaxSearchAttempts {
		return bad("more than %d attempts", MaxSearchAttempts)
	}
	exclusions, err := sc.searchExclusions()
	if err != nil {
		return err
	}
	if err := sc.validateScanPolicy(); err != nil {
		return err
	}
	if err := checkHashedRemainder(prefixes, exclusions, hashing); err != nil {
		return bad("%v", err)
	}
	return ErrSearchNotSupported
}

// searchRanges parses the ranges and returns them with the number of addresses
// they cover. A range must be a private IPv4 block of /16 to /32; ranges may
// not overlap, and at most MaxSearchRanges are allowed.
func searchRanges(ranges []string) ([]netip.Prefix, uint64, error) {
	if len(ranges) == 0 {
		return nil, 0, bad("a search has no ranges")
	}
	if len(ranges) > MaxSearchRanges {
		return nil, 0, bad("more than %d search ranges", MaxSearchRanges)
	}
	prefixes := make([]netip.Prefix, 0, len(ranges))
	var total uint64
	for i, r := range ranges {
		p, err := netip.ParsePrefix(strings.TrimSpace(r))
		if err != nil {
			return nil, 0, bad("search range %d is not a CIDR block", i)
		}
		if p.Addr().Is6() {
			return nil, 0, bad("search range %d: IPv6 ranges cannot be searched", i)
		}
		if !inPrivateSearchPrefix(p) {
			return nil, 0, bad("search range %d is not a private IPv4 range", i)
		}
		if p.Bits() < 16 {
			return nil, 0, bad("search range %d is wider than /16", i)
		}
		for j := range prefixes {
			if prefixes[j].Overlaps(p) {
				return nil, 0, bad("search ranges %d and %d overlap", j, i)
			}
		}
		prefixes = append(prefixes, p)
		total += uint64(1) << (32 - p.Bits())
	}
	if total > MaxSearchAddresses {
		return nil, 0, bad("more than %d addresses", MaxSearchAddresses)
	}
	return prefixes, total, nil
}

// inPrivateSearchPrefix reports whether p lies wholly inside one of the
// private IPv4 ranges. The base address being private is not enough: a block
// may start private and still reach outside it (for example 172.16.0.0/8).
func inPrivateSearchPrefix(p netip.Prefix) bool {
	for _, priv := range privateSearchPrefixes {
		if priv.Bits() <= p.Bits() && priv.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// searchPorts checks the port list: at most MaxSearchPorts, each in 1..65535,
// none blocked for searches, none listed twice.
func searchPorts(ports []int) error {
	if len(ports) == 0 {
		return bad("a search has no ports")
	}
	if len(ports) > MaxSearchPorts {
		return bad("more than %d search ports", MaxSearchPorts)
	}
	seen := map[int]int{}
	for i, p := range ports {
		if p < 1 || p > 65535 {
			return bad("search port %d is out of range", i)
		}
		if isBlockedSearchPort(p) {
			return bad("search port %d is blocked for searches", i)
		}
		if first, ok := seen[p]; ok {
			return bad("search port %d is listed twice, first as port %d", i, first)
		}
		seen[p] = i
	}
	return nil
}

// searchExclusions checks and returns the deny entries of a search, which must
// be addresses or blocks: a name or a suffix says nothing reliable about which
// addresses to avoid.
func (sc *Scope) searchExclusions() ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(sc.Policy.Deny))
	for i, e := range sc.Policy.Deny {
		if !isAddrOrBlock(e) {
			return nil, bad("deny entry %d: a search can exclude only addresses and blocks", i)
		}
		out = append(out, addrOrPrefix(e))
	}
	return out, nil
}

// isAddrOrBlock reports whether s is a single address or a CIDR block, the
// only exclusions a search accepts.
func isAddrOrBlock(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return true
	}
	_, err := netip.ParsePrefix(s)
	return err == nil
}

// addrOrPrefix turns an address or block the search already accepted into a
// prefix. IPv4-mapped addresses are judged by the IPv4 address they carry.
func addrOrPrefix(s string) netip.Prefix {
	s = strings.ToLower(strings.TrimSpace(s))
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen())
	}
	p, _ := netip.ParsePrefix(s)
	return p
}

// CheckSearchLines reports why a search cannot run against the collector's
// local lines: every range must lie inside the allow list, and a range
// entirely on the deny list is refused. The deny and allow lists are the
// parsed collector settings, each as the blocks they hold.
func (sc Scope) CheckSearchLines(deny, allow []netip.Prefix) error {
	if sc.Search == nil {
		return nil
	}
	for i, r := range sc.Search.Ranges {
		p, err := netip.ParsePrefix(strings.TrimSpace(r))
		if err != nil {
			continue // already refused by the range checks
		}
		if !coveredBy(p, allow) {
			return bad("search range %d is not on the collector's allow list", i)
		}
		if coveredBy(p, deny) {
			return bad("search range %d is entirely on the collector's deny list", i)
		}
	}
	return nil
}

// coveredBy reports whether p lies wholly inside one of the prefixes.
func coveredBy(p netip.Prefix, prefixes []netip.Prefix) bool {
	for _, q := range prefixes {
		if q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// checkHashedRemainder refuses, only when hashing is on, a search whose /24
// blocks keep fewer than minHashedRemainderPerBlock addresses after the
// exclusions. A smaller remainder would let hashed host names be matched back
// to their addresses.
func checkHashedRemainder(ranges, exclusions []netip.Prefix, hashing bool) error {
	if !hashing {
		return nil
	}
	for _, block := range touched24s(ranges) {
		remaining := 0
		for a, i := block.Addr(), 0; i < 256; i++ {
			if inAny(a, ranges) && !inAny(a, exclusions) {
				remaining++
			}
			a = a.Next()
		}
		if remaining < minHashedRemainderPerBlock {
			return errors.New("leave this block out, or search more of it")
		}
	}
	return nil
}

func inAny(a netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// touched24s returns the distinct /24 blocks the ranges cover.
func touched24s(ranges []netip.Prefix) []netip.Prefix {
	seen := map[netip.Prefix]bool{}
	var out []netip.Prefix
	for _, p := range ranges {
		p = p.Masked()
		b := netip.PrefixFrom(p.Addr(), 24).Masked()
		n := 1
		if p.Bits() < 24 {
			n = 1 << (24 - p.Bits())
		}
		for range n {
			if !seen[b] {
				seen[b] = true
				out = append(out, b)
			}
			b = next24(b)
		}
	}
	slices.SortFunc(out, func(x, y netip.Prefix) int { return x.Addr().Compare(y.Addr()) })
	return out
}

// next24 returns the /24 block after b. The carry from 10.x.255.0 wraps, but
// the caller never reads the block after the last one it needs.
func next24(b netip.Prefix) netip.Prefix {
	a := b.Addr().As4()
	a[2]++
	return netip.PrefixFrom(netip.AddrFrom4(a), 24)
}
