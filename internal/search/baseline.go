package search

import (
	"net/netip"
	"slices"
	"time"
)

// Place is one known endpoint (address and port) that is silent now, with the
// time of its attempt. A silence is reported per place, so a server with four
// open ports that are all silent is four silences.
type Place struct {
	Addr netip.Addr
	Port int
	At   time.Time
}

// Result is what one block produces at the end of a finished search.
type Result struct {
	// TooSmall means the baseline has fewer than four addresses, so the good
	// rule cannot apply; nothing is sent, and the new baseline is whatever
	// gave a certificate now.
	TooSmall bool
	// Good means the block passed the good-block rule; its silences are
	// reported.
	Good bool
	// NewBaseline is the set of addresses that become the new baseline. It is
	// empty when the old baseline stays.
	NewBaseline []netip.Addr
	// Silences are the block's silent places to report; set only when Good.
	Silences []Place
}

// Silent computes one block's silences and new baseline at the end of a
// finished, not skipped search. baseline is the set of addresses that gave a
// certificate in the block's last good search; certNow the set that gave one
// now; silentPlaces every known place in the block that is silent now, each
// with the time of its attempt. An address is silent when it is not in
// certNow. The block is good when the baseline has at least four addresses and
// not more than half of them are silent now, or when at least as many
// addresses gave a certificate now as the baseline has. In a good block every
// silent place is reported, also those outside the baseline, and the
// certificate-givers now become the new baseline; otherwise nothing is sent
// and the baseline stays.
func Silent(baseline []netip.Addr, certNow map[netip.Addr]bool, silentPlaces []Place) Result {
	if len(baseline) < 4 {
		return Result{TooSmall: true, NewBaseline: sortedKeys(certNow)}
	}
	silent := 0
	for _, a := range baseline {
		if !certNow[a] {
			silent++
		}
	}
	if silent > len(baseline)/2 && len(certNow) < len(baseline) {
		// Mostly silent: nothing is sent and the baseline stays.
		return Result{}
	}
	return Result{Good: true, NewBaseline: sortedKeys(certNow), Silences: sortedPlaces(silentPlaces)}
}

func sortedKeys(set map[netip.Addr]bool) []netip.Addr {
	out := make([]netip.Addr, 0, len(set))
	for a := range set {
		out = append(out, a)
	}
	slices.SortFunc(out, func(x, y netip.Addr) int { return x.Compare(y) })
	return out
}

func sortedPlaces(ps []Place) []Place {
	out := slices.Clone(ps)
	slices.SortFunc(out, func(x, y Place) int {
		if c := x.Addr.Compare(y.Addr); c != 0 {
			return c
		}
		return x.Port - y.Port
	})
	return out
}

// Summary counts the blocks of a finished search by their outcome. The admins
// see, in effect: "In N blocks most known servers did not answer. Nothing was
// changed. Check the network."
type Summary struct {
	Total        int
	TooSmall     int
	Skipped      int
	MostlySilent int
}

// Add folds one block's result into the summary.
func (s *Summary) Add(r Result) {
	s.Total++
	switch {
	case r.TooSmall:
		s.TooSmall++
	case r.Good:
		// counted in Total only
	default:
		s.MostlySilent++
	}
}
