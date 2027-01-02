package scope

import (
	"net/netip"

	"github.com/uvamai/meiscope-collector/internal/health"
)

// NotContacted lists the entries of sc that the collector's own settings keep
// it from contacting, for the not_allowed part of the health report. refusal
// judges one literal address and returns a health.Reason* word, or "" when
// the settings allow it (runner.(*Runner).Refusal).
//
// A target counts when its host is a literal address that refusal refuses. A
// target with a name is not judged: the report resolves nothing. A search
// range counts when every address the search would try in it (not skipped by
// rule 3, not excluded by the order's own deny entries) is refused; it takes
// the reason most of those addresses have, and on a tie the probe's order:
// always refused, then denied, then not in allow. A range the order's deny
// entries leave empty is the scope's choice, not the collector's, and does
// not count.
//
// The result holds positions and words only, never an address.
func (sc *Scope) NotContacted(refusal func(netip.Addr) string) health.ScopeRefusals {
	out := health.ScopeRefusals{ScopeID: sc.ID, Version: sc.Version}
	if refusal == nil {
		return out
	}
	if sc.Search == nil {
		for i, t := range sc.Targets {
			a, err := netip.ParseAddr(t.Host)
			if err != nil {
				continue // a name: not judged without resolving it
			}
			if why := refusal(a.WithZone("").Unmap()); why != "" {
				out.Refused = append(out.Refused, health.Refused{Position: i, Reason: why})
			}
		}
		out.Total = len(out.Refused)
		return out
	}
	ranges, exclusions, _, err := sc.SearchPlan()
	if err != nil {
		return out // an order that is not valid runs nothing and is refused as a whole
	}
	skipped := skippedAddresses(ranges)
	for i, p := range ranges {
		if why := wholeRangeRefused(p, exclusions, skipped, refusal); why != "" {
			out.Refused = append(out.Refused, health.Refused{Position: i, Reason: why})
		}
	}
	out.Total = len(out.Refused)
	return out
}

// reasonOrder is the probe's order of the reasons, used to break a tie.
var reasonOrder = []string{health.ReasonAlwaysRefused, health.ReasonDenied, health.ReasonNotInAllow}

// wholeRangeRefused returns the reason of p when every address the search
// would try in p is refused, or "" when one of them is allowed or none is
// tried at all.
func wholeRangeRefused(p netip.Prefix, exclusions []netip.Prefix, skipped map[netip.Addr]bool, refusal func(netip.Addr) string) string {
	counts := map[string]int{}
	tried := 0
	n := 1 << (32 - p.Bits())
	for a, i := p.Addr(), 0; i < n; i++ {
		if !skipped[a] && !inAny(a, exclusions) {
			tried++
			why := refusal(a)
			if why == "" {
				return ""
			}
			counts[why]++
		}
		a = a.Next()
	}
	if tried == 0 {
		return ""
	}
	best := ""
	for _, why := range reasonOrder {
		if counts[why] > counts[best] {
			best = why
		}
	}
	return best
}

// SearchRefusedWhole reports whether the collector's own settings refuse every
// address the search of sc would try (not skipped by rule 3, not excluded by
// the order's own deny entries), so none of it runs and the search reports
// not_allowed. A search that would try no address at all is not refused by
// the settings: the order left everything out. refusal is
// runner.(*Runner).Refusal; nil refuses nothing.
//
// This judges the collector's settings only. The order's own smallest-block
// rule is CheckHashedSearch, and both apply.
func (sc *Scope) SearchRefusedWhole(refusal func(netip.Addr) string) bool {
	if refusal == nil || sc.Search == nil {
		return false
	}
	ranges, exclusions, _, err := sc.SearchPlan()
	if err != nil {
		return false
	}
	skipped := skippedAddresses(ranges)
	tried := 0
	for _, block := range touched24s(ranges) {
		for a, i := block.Addr(), 0; i < 256; i++ {
			if inAny(a, ranges) && !inAny(a, exclusions) && !skipped[a] {
				tried++
				if refusal(a) == "" {
					return false
				}
			}
			a = a.Next()
		}
	}
	return tried > 0
}

// LeftOutBlocks returns the /24 blocks a hashing collector leaves out of the
// search of sc (ScopeSearch rule 5): the order leaves at least 14 addresses
// to try there, but the collector's own settings leave only 1 to 13. Fewer
// addresses would let hashed host names be matched back to their addresses,
// so no address of such a block is contacted; the report counts the block in
// blocks_left_out and its addresses in addresses_denied. A block the settings
// leave at 0 is not left out: nothing there is contacted anyway. Without
// hashing nothing is left out. Ranges inside the same /24 count together, and
// the skipped first and last addresses do not count.
func (sc *Scope) LeftOutBlocks(refusal func(netip.Addr) string, hashed bool) []netip.Prefix {
	if !hashed || refusal == nil || sc.Search == nil {
		return nil
	}
	ranges, exclusions, _, err := sc.SearchPlan()
	if err != nil {
		return nil
	}
	skipped := skippedAddresses(ranges)
	var out []netip.Prefix
	for _, block := range touched24s(ranges) {
		byOrder, bySettings := 0, 0
		for a, i := block.Addr(), 0; i < 256; i++ {
			if inAny(a, ranges) && !inAny(a, exclusions) && !skipped[a] {
				byOrder++
				if refusal(a) == "" {
					bySettings++
				}
			}
			a = a.Next()
		}
		if byOrder >= minHashedRemainderPerBlock && bySettings > 0 && bySettings < minHashedRemainderPerBlock {
			out = append(out, block)
		}
	}
	return out
}
