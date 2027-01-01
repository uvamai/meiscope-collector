package health

import (
	"cmp"
	"fmt"
	"slices"
)

// The reasons of NotAllowedScope, one per list: the collector's own settings
// name why an entry was not contacted.
const (
	// ReasonDenied: the local list of denied addresses holds the address.
	ReasonDenied = "denied"
	// ReasonAlwaysRefused: the address is of a kind that is never contacted.
	ReasonAlwaysRefused = "always_refused"
	// ReasonNotInAllow: a private address the local list of allowed
	// networks does not hold.
	ReasonNotInAllow = "not_in_allow"
)

// The words of SettingState.
const (
	SettingOK         = "ok"
	SettingMissing    = "missing"
	SettingUnreadable = "unreadable"
)

// MaxPositionsInReport bounds the positions listed over all scopes, so the
// not_allowed part together with two full searches stays within MaxBytes.
// A position takes at most 6 bytes; the scopes themselves at most about 4
// KiB, two searches of 32 ranges about 7 KiB.
const MaxPositionsInReport = 400

// Refused is one entry of a scope that was not contacted: its position in
// targets or in search.ranges, counted from 0, and one of the Reason words.
type Refused struct {
	Position int
	Reason   string
}

// ScopeRefusals are the entries of one scope that were not contacted. Total
// counts all of them; Refused may hold fewer when some could not be judged
// without contacting anything (a name is not resolved for the report).
type ScopeRefusals struct {
	ScopeID string
	Version int64
	Total   int
	Refused []Refused
}

// BuildNotAllowed builds the not_allowed part from the states of the two
// local lines and the scopes with entries that were not contacted. It returns
// nil when there is nothing to report: both lines ok and no such scope.
//
// While deny_line is unreadable nothing at all is contacted, so no scope is
// listed. Otherwise the scopes are listed by id, at most 32; the rest count in
// scopes_left_out. Each scope lists at most 100 positions, and all scopes
// together at most MaxPositionsInReport; positions are left out from the
// highest, never total.
func BuildNotAllowed(allowLine, denyLine string, scopes []ScopeRefusals) *NotAllowed {
	out := &NotAllowed{AllowLine: allowLine, DenyLine: denyLine, Scopes: []NotAllowedScope{}}
	if denyLine != SettingUnreadable {
		listed := make([]ScopeRefusals, 0, len(scopes))
		for _, sc := range scopes {
			if sc.Total > 0 {
				listed = append(listed, sc)
			}
		}
		slices.SortFunc(listed, func(a, b ScopeRefusals) int { return cmp.Compare(a.ScopeID, b.ScopeID) })
		if len(listed) > maxScopesListed {
			out.ScopesLeftOut = min(len(listed)-maxScopesListed, maxScopesLeftOut)
			listed = listed[:maxScopesListed]
		}
		budget := MaxPositionsInReport
		for _, sc := range listed {
			ns := scopeEntry(sc, min(maxPositions, budget))
			budget -= len(ns.Denied) + len(ns.AlwaysRefused) + len(ns.NotInAllow)
			out.Scopes = append(out.Scopes, ns)
		}
	}
	if allowLine == SettingOK && denyLine == SettingOK && len(out.Scopes) == 0 {
		return nil
	}
	return out
}

// scopeEntry lists at most room positions of sc, the lowest first, each once
// and in rising order within its list. A position with a word that is not a
// reason, or out of the scope's limits, is not listed; total stays.
func scopeEntry(sc ScopeRefusals, room int) NotAllowedScope {
	ns := NotAllowedScope{
		ScopeID: sc.ScopeID, Version: sc.Version, Total: min(sc.Total, maxScopeEntries),
		Denied: []int{}, AlwaysRefused: []int{}, NotInAllow: []int{},
	}
	rs := slices.Clone(sc.Refused)
	slices.SortStableFunc(rs, func(a, b Refused) int { return cmp.Compare(a.Position, b.Position) })
	n, last := 0, -1
	for _, r := range rs {
		if n >= room || n >= ns.Total {
			break
		}
		if r.Position <= last || r.Position < 0 || r.Position >= maxScopeEntries {
			continue
		}
		switch r.Reason {
		case ReasonDenied:
			ns.Denied = append(ns.Denied, r.Position)
		case ReasonAlwaysRefused:
			ns.AlwaysRefused = append(ns.AlwaysRefused, r.Position)
		case ReasonNotInAllow:
			ns.NotInAllow = append(ns.NotInAllow, r.Position)
		default:
			continue
		}
		n, last = n+1, r.Position
	}
	return ns
}

// CheckSearch applies the rules of one SearchReport, so a kept search that no
// longer passes them can be left out instead of the whole report refused.
func CheckSearch(s Search) error {
	if err := checkSearch(&s); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return nil
}
