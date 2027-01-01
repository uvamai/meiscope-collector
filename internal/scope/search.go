package scope

import (
	"encoding/binary"
	"net/netip"
	"slices"

	"github.com/uvamai/meiscope-collector/pkg/probe"
)

// NOT BUILT HERE (later work): rule 6 (two_searches) keeps one of two
// searches by what it searches for; a test that the running collector calls
// CheckSearchLines against its own allow and deny lines; and the version of a
// refused search. None of these is built in this step.

// Search is the address-range form of a scope: private IPv4 ranges and a port
// list, in place of the explicit target list. A scope carries either Targets
// or a Search, never both. Every search order is checked here; one violation
// refuses the whole order.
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
	MinSearchPerSecond      = 1
	MaxSearchPerSecond      = 10
)

// privateSearchPrefixes are the IPv4 ranges a search may cover.
var privateSearchPrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

// blockedSearchPorts are the ports a search cannot probe: printers, industrial
// controllers, building and medical equipment and serial adapters can react
// badly to an unexpected connection. The list is sorted for binary search and
// is reviewed at every release against the current references for those
// protocols, so a new or renamed port is never missed.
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

// BlockedSearchPort reports whether p is a port a search must not probe. An
// ordinary target may still list such a port: the run then logs the override.
func BlockedSearchPort(p int) bool { return isBlockedSearchPort(p) }

// minHashedRemainderPerBlock is how many addresses must stay in a /24 block
// after exclusions when host-name hashing is on (a /28 has 16).
const minHashedRemainderPerBlock = 14

// validateSearch checks a search order. One violation refuses the whole order; a scope
// that carries a search and explicit targets, or a reserved name, is refused
// before this runs.
func validateSearch(sc *Scope) error {
	if len(sc.Targets) > 0 {
		return bad("a search and explicit targets cannot both be set")
	}
	if len(sc.NamesByIP) > 0 {
		return bad("names_by_ip cannot be set on a search")
	}
	if len(sc.Domains) > 0 {
		return bad("domains cannot be set on a search")
	}
	if sc.Policy.DryRun {
		return bad("a search cannot be a dry run")
	}
	if sc.Search.MaxPerSecond < MinSearchPerSecond || sc.Search.MaxPerSecond > MaxSearchPerSecond {
		return bad("max_per_second must be %d..%d", MinSearchPerSecond, MaxSearchPerSecond)
	}
	if sc.RescanIntervalSeconds < MinSearchInterval {
		return bad("rescan_interval_seconds must be at least %d for a search", MinSearchInterval)
	}
	_, addresses, err := searchRanges(sc.Search.Ranges)
	if err != nil {
		return err
	}
	if err := searchPorts(sc.Search.Ports); err != nil {
		return err
	}
	if addresses*uint64(len(sc.Search.Ports)) > MaxSearchAttempts {
		return bad("more than %d attempts", MaxSearchAttempts)
	}
	if _, err := sc.searchExclusions(); err != nil {
		return err
	}
	return sc.validateSearchPolicy()
}

// CheckHashedSearch applies the smallest-block rule (rule 5) of a verified
// search order for a collector that hashes host names: every /24 block must
// keep at least 14 addresses after the exclusions, so that a hashed result
// cannot name one device. hashed is the collector's own mode at the time the
// order is to run, not what the core says; a collector whose mode is not known
// passes true. An order that is not a search passes.
func (sc *Scope) CheckHashedSearch(hashed bool) error {
	if sc.Search == nil || !hashed {
		return nil
	}
	prefixes, _, err := searchRanges(sc.Search.Ranges)
	if err != nil {
		return err
	}
	exclusions, err := sc.searchExclusions()
	if err != nil {
		return err
	}
	if checkHashedRemainder(prefixes, exclusions, true) {
		return bad("a block would keep fewer than %d addresses to hash; leave it out, or search more of it", minHashedRemainderPerBlock)
	}
	return nil
}

// SearchPlan returns the ranges, the exclusions (the order's deny entries) and
// the ports of a verified search order.
func (sc *Scope) SearchPlan() (ranges, exclusions []netip.Prefix, ports []int, err error) {
	if sc.Search == nil {
		return nil, nil, nil, bad("not a search order")
	}
	ranges, _, err = searchRanges(sc.Search.Ranges)
	if err != nil {
		return nil, nil, nil, err
	}
	exclusions, err = sc.searchExclusions()
	if err != nil {
		return nil, nil, nil, err
	}
	return ranges, exclusions, slices.Clone(sc.Search.Ports), nil
}

// KeepSearch picks the one search order a collector runs when more than one is
// live (MaxSearchesPerCollector): the one it already searches for (running is
// its id), else the one with the earliest not_before, and at the same time the
// id that sorts first.
func KeepSearch(running string, searches []*Scope) *Scope {
	var keep *Scope
	for _, sc := range searches {
		if sc.ID == running && running != "" {
			return sc
		}
		if keep == nil || sc.NotBefore.Before(keep.NotBefore) || (sc.NotBefore.Equal(keep.NotBefore) && sc.ID < keep.ID) {
			keep = sc
		}
	}
	return keep
}

// The limits a search is held to, whatever a scope asks for. A search is
// paced by max_per_second, so a value that asks for more is lowered to these
// rather than refused, and a gentler value stays. These are the search's own
// limits, not the ordinary scan limits (10 per /24 per second, burst 10, 15 s
// timeout, 100 % canary): a search covers whole blocks at once and must stay
// gentler.
const (
	searchRatePer24      = 1.0
	searchBurst          = 1
	searchConnectTimeout = 5
	searchCanaryPercent  = 1.0
)

// validateSearchPolicy holds a search to the fixed search limits above. A
// value above one of them is lowered to it, because a search is paced by
// max_per_second and is simply run at the limit; a value that cannot be
// lowered (a non-positive rate, a zero burst, a timeout below 1 second, a
// negative canary) and a window that cannot be read still refuse the whole
// search. The lowered values are kept on the scope, so the run uses them.
func (sc *Scope) validateSearchPolicy() error {
	p := &sc.Policy
	if p.RatePer24 <= 0 {
		return bad("rate_per_24 must be in (0, %v]", searchRatePer24)
	}
	p.RatePer24 = min(p.RatePer24, searchRatePer24)
	if p.Burst < 1 {
		return bad("burst must be 1..%d", searchBurst)
	}
	p.Burst = min(p.Burst, searchBurst)
	switch {
	case p.ConnectTimeoutSeconds == 0:
		p.ConnectTimeoutSeconds = searchConnectTimeout
	case p.ConnectTimeoutSeconds < 1:
		return bad("connect_timeout_seconds must be 1..%d", searchConnectTimeout)
	}
	p.ConnectTimeoutSeconds = min(p.ConnectTimeoutSeconds, searchConnectTimeout)
	if p.CanaryPercent == 0 {
		p.CanaryPercent = searchCanaryPercent
	}
	if p.CanaryPercent < 0 {
		return bad("canary_percent must be 0..%v", searchCanaryPercent)
	}
	p.CanaryPercent = min(p.CanaryPercent, searchCanaryPercent)
	for i, w := range p.Windows {
		if _, err := parseHHMM(w.Start); err != nil {
			return bad("window %d: start is not HH:MM", i)
		}
		if _, err := parseHHMM(w.End); err != nil {
			return bad("window %d: end is not HH:MM", i)
		}
	}
	return nil
}

// searchRanges parses the ranges and returns them with the number of addresses
// they cover. A range must be a private IPv4 block of /16 to /32, written with
// its first address; ranges may not overlap, and at most MaxSearchRanges are
// allowed.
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
		p, err := netip.ParsePrefix(r)
		if err != nil || p.String() != r {
			return nil, 0, bad("search range %d is not a CIDR block", i)
		}
		if p.Addr().Is6() {
			return nil, 0, bad("search range %d: IPv6 ranges cannot be searched", i)
		}
		if p != p.Masked() {
			return nil, 0, bad("search range %d is not written with its first address", i)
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
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" && a.String() == s {
		return true
	}
	p, err := netip.ParsePrefix(s)
	return err == nil && p.String() == s
}

// addrOrPrefix turns an address or block the search already accepted into a
// prefix. IPv4-mapped addresses are judged by the IPv4 address they carry,
// exactly as the probe's deny and allow lists do (probe.UnmapPrefix), so an
// exclusion written as ::ffff:10.20.0.0/125 names the IPv4 block it carries
// and cannot be slipped past.
func addrOrPrefix(s string) netip.Prefix {
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen())
	}
	p, _ := netip.ParsePrefix(s)
	return probe.UnmapPrefix(p)
}

// CheckSearchLines judges a search against the collector's local lines. Every
// range must be a private IPv4 block written with its first address, /16 or
// narrower, and lie inside the allow list (a range split over two allow
// blocks is still allowed). A range that the deny list covers entirely is
// left out and counted, not refused: the runtime leaves it out and counts it
// in blocks_left_out. An unreadable, empty or non-private range is refused,
// because it says nothing reliable about which addresses to leave out. The
// deny and allow lists are the parsed collector settings, each as the blocks
// they hold.
func (sc Scope) CheckSearchLines(deny, allow []netip.Prefix) (blocksLeftOut int, err error) {
	if sc.Search == nil {
		return 0, nil
	}
	if len(sc.Search.Ranges) == 0 {
		return 0, bad("a search has no ranges")
	}
	for i, r := range sc.Search.Ranges {
		p, perr := netip.ParsePrefix(r)
		if perr != nil || p.String() != r || !p.IsValid() {
			return blocksLeftOut, bad("search range %d cannot be read", i)
		}
		if p != p.Masked() {
			return blocksLeftOut, bad("search range %d is not written with its first address", i)
		}
		if !inPrivateSearchPrefix(p) {
			return blocksLeftOut, bad("search range %d is not a private IPv4 range", i)
		}
		if p.Bits() < 16 {
			return blocksLeftOut, bad("search range %d is wider than /16", i)
		}
		if !coveredByAny(p, allow) {
			return blocksLeftOut, bad("search range %d is not on the collector's allow list", i)
		}
		if coveredByAny(p, deny) {
			blocksLeftOut++
		}
	}
	return blocksLeftOut, nil
}

// coveredByAny reports whether every address of p lies inside at least one of
// the prefixes. A search range is at most /16 (65536 addresses), so the walk
// is bounded.
func coveredByAny(p netip.Prefix, prefixes []netip.Prefix) bool {
	if len(prefixes) == 0 {
		return false
	}
	n := 1 << (p.Addr().BitLen() - p.Bits())
	for a, i := p.Addr(), 0; i < n; i++ {
		if !inAny(a, prefixes) {
			return false
		}
		a = a.Next()
	}
	return true
}

// checkHashedRemainder reports, only when hashing is on, that a /24 block
// would keep fewer than minHashedRemainderPerBlock addresses to try after the
// exclusions. A smaller remainder would let hashed host names be matched back
// to their addresses. A block with none left is fine: the runtime leaves it
// out and counts it in blocks_left_out. Ranges inside the same /24 count
// together, and the first and last address of a /24-or-larger range (which
// are never tried) do not count.
func checkHashedRemainder(ranges, exclusions []netip.Prefix, hashing bool) bool {
	if !hashing {
		return false
	}
	skipped := skippedAddresses(ranges)
	for _, block := range touched24s(ranges) {
		remaining := 0
		for a, i := block.Addr(), 0; i < 256; i++ {
			if inAny(a, ranges) && !inAny(a, exclusions) && !skipped[a] {
				remaining++
			}
			a = a.Next()
		}
		if remaining > 0 && remaining < minHashedRemainderPerBlock {
			return true
		}
	}
	return false
}

// skippedAddresses returns the first and last address of every range of /24 or
// larger, which rule 3 never tries; they are in none of the counts.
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
