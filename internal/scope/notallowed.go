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
