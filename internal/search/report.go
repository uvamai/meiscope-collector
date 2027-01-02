package search

import (
	"net/netip"
	"slices"
	"time"

	"github.com/uvamai/meiscope-collector/internal/health"
	"github.com/uvamai/meiscope-collector/internal/scope"
)

// ReportInput is what the search part of the health report needs besides the
// saved state. The state holds only the order's id; the version, the plan and
// the window come from the order the collector holds now (ReportInputFrom),
// and the local settings from the runner.
type ReportInput struct {
	ScopeID string
	Version int64
	// Ranges, Exclusions and Ports are the order's plan as the collector
	// reads it now (scope.(*Scope).SearchPlan).
	Ranges     []netip.Prefix
	Exclusions []netip.Prefix
	Ports      []int
	Policy     scope.ScanPolicy // its windows
	// Refusal judges an address against the collector's own settings
	// (runner.(*SearchDialer).Refusal); nil refuses nothing.
	Refusal func(netip.Addr) string
	// Own are the collector's own addresses, which a search never contacts.
	Own []netip.Addr
	// LeftOut are the /24 blocks a hashing collector leaves out
	// (scope.(*Scope).LeftOutBlocks): counted in blocks_left_out, and their
	// addresses in addresses_denied.
	LeftOut []netip.Prefix
	Now     time.Time
	// PausedByPerson: a person paused the collector (pause.json).
	PausedByPerson bool
	// NotAllowed: the collector's own settings do not allow the whole search,
	// so none of it runs.
	NotAllowed bool
	// OneNumber sends one number for the whole search in every list, as a
	// collector that hashes host names must.
	OneNumber bool
}

// ReportInputFrom takes the order's id, version, plan and windows from sc, and
// OneNumber from hashed, the collector's own mode (true when the mode is not
// known: a hashing collector sends one number for the whole search, M-R2). The
// caller adds the local settings, the time and the pause.
func ReportInputFrom(sc *scope.Scope, hashed bool) (ReportInput, error) {
	ranges, exclusions, ports, err := sc.SearchPlan()
	if err != nil {
		return ReportInput{}, err
	}
	return ReportInput{
		ScopeID: sc.ID, Version: sc.Version,
		Ranges: ranges, Exclusions: exclusions, Ports: ports, Policy: sc.Policy,
		OneNumber: hashed,
	}, nil
}

// maxBlocks is the contract's largest block count (BlockCount).
const maxBlocks = 288

// The state words of SearchReport.
const (
	wordNotAllowed         = "not_allowed"
	wordTrial              = "trial"
	wordWaitingAfterTrial  = "waiting_after_trial"
	wordRunning            = "running"
	wordOutsideWindow      = "outside_window"
	wordStopped            = "stopped"
	wordFinished           = "finished"
	wordFinishedIncomplete = "finished_incomplete"
	stopPerson             = "person"
)

// finished reports whether the state is a search that ran to its end: it
// started once and its secret is gone.
func (s State) finished() bool { return s.Secret == [32]byte{} && !s.LastStart.IsZero() }

// Searches is the searches part of the health report: the current search
// first, then the last finished one. A search that has just finished is its
// own last finished search and is listed once. It returns nil when no search
// ever started. With in.OneNumber every report, also a kept one, has one
// number per list. A kept search that no longer passes the contract's rules (a
// file changed by hand) is left out, so the rest of the report still goes.
func Searches(s State, in ReportInput) []health.Search {
	var out []health.Search
	kept := s.Finished != nil
	switch {
	case s.finished() && kept && s.Finished.Start.Equal(s.LastStart):
		out = append(out, s.Finished.Report) // this search, as it was kept when it ended
	case s.finished():
		out = append(out, s.Report(in)) // ended, not kept yet: an older kept one is replaced
	case s.Secret != [32]byte{}:
		out = append(out, s.Report(in))
		if kept {
			out = append(out, s.Finished.Report)
		}
	case kept:
		out = append(out, s.Finished.Report)
	}
	if in.OneNumber {
		// A report kept before hashing was turned on still holds one number
		// per range: a collector that hashes now sends one for the whole search.
		for i := range out {
			out[i].Counts = oneNumber(out[i].Counts)
		}
	}
	valid := out[:0]
	for _, r := range out {
		if health.CheckSearch(r) == nil {
			valid = append(valid, r)
		}
	}
	if len(valid) == 0 {
		return nil
	}
	return valid
}

// FinishedSearch is the report of the last finished search, kept in the
// state when it ended so that it is still reported while the next one runs.
// Start is the LastStart of that search.
type FinishedSearch struct {
	Start  time.Time     `json:"start"`
	Report health.Search `json:"report"`
}

// KeepFinished keeps the report of a search that has just finished in the
// state, under the order it ran for, so the next search still reports it. It
// does nothing while the search runs.
func (s *State) KeepFinished(in ReportInput) {
	if !s.finished() {
		return
	}
	s.Finished = &FinishedSearch{Start: s.LastStart, Report: s.Report(in)}
}

// Report builds the SearchReport of this state. Every count is per range of
// the order in its order, or one number for the whole search when the order's
// ranges are no longer the ranges the search started with, or when
// in.OneNumber asks for it.
func (s State) Report(in ReportInput) health.Search {
	c := s.counts(in)
	r := health.Search{ScopeID: in.ScopeID, Version: in.Version, Counts: c}
	if len(s.SkippedBlocks) > 0 {
		r.BlocksSkipped = len(s.SkippedBlocks)
	}
	r.BlocksLeftOut = min(len(in.LeftOut), maxBlocks)
	if s.Blocks != nil && s.finished() {
		r.BlocksTooSmall = min(s.Blocks.TooSmall, maxBlocks)
		r.BlocksMostlySilent = min(s.Blocks.MostlySilent, maxBlocks)
	}
	var first, ended time.Time
	if s.Totals != nil {
		first, ended = s.Totals.FirstContact, s.Totals.Ended
	}
	if first.IsZero() && s.finished() {
		first = s.LastStart // it ended without a contact: it was allowed from its start
	}
	if !first.IsZero() {
		r.StartedAt = &first
	}
	switch {
	case s.finished():
		if ended.IsZero() || ended.Before(first) {
			ended = first
		}
		r.EndedAt = &ended
		r.State = wordFinishedIncomplete
		if sum(c.Tried) == sum(c.Planned) {
			r.State = wordFinished
		}
	case in.NotAllowed:
		r.State, r.StartedAt = wordNotAllowed, nil
	case s.Stopped:
		r.State, r.StopReason = wordStopped, s.StopReason
	case in.PausedByPerson:
		r.State, r.StopReason = wordStopped, stopPerson
	case !in.Policy.InWindow(in.Now):
		r.State = wordOutsideWindow
	case !s.TrialWaitUntil.IsZero() && in.Now.Before(s.TrialWaitUntil):
		r.State = wordWaitingAfterTrial
	case !s.TrialPassed:
		r.State = wordTrial
	default:
		r.State = wordRunning
	}
	return r
}

// counts builds SearchCounts. planned follows the contract (rule 5): per
// range, the addresses the search tries there times the ports the order
// still holds. An address counts in addresses_excluded when the order leaves
// it out now (or left it out when the search started), else in
// addresses_denied when the collector's own settings refuse it or it is one of
// the collector's own; the first and last address of a range of /24 or more
// count in neither. A place tried before the order or a setting took it out
// was planned when it was tried, so planned is never below tried.
//
// A search makes no attempt with a server name, so name_attempts and
// names_left_out are 0.
func (s State) counts(in ReportInput) health.Counts {
	n := len(s.Ranges)
	t := s.Totals
	if t == nil {
		t = &Totals{}
	}
	in0 := make(map[netip.Addr]bool, len(s.Addresses))
	for _, a := range s.Addresses {
		in0[a] = true
	}
	own := make(map[netip.Addr]bool, len(in.Own))
	for _, a := range in.Own {
		own[a.Unmap()] = true
	}
	ports := 0
	for _, p := range s.Ports {
		if slices.Contains(in.Ports, p) {
			ports++
		}
	}
	skipped := skippedAddresses(s.Ranges)
	c := health.Counts{
		Planned: make([]int, n), Tried: listOf(t.Tried, n), Certificates: listOf(t.Certificates, n),
		TLSWithoutCertificate: listOf(t.TLSWithoutCertificate, n), OpenWithoutTLS: listOf(t.OpenWithoutTLS, n),
		Refused: listOf(t.Refused, n), NoAnswer: listOf(t.NoAnswer, n), OwnErrors: listOf(t.OwnErrors, n),
		NameAttempts: make([]int, n), NamesLeftOut: make([]int, n),
		AddressesAnswered: listOf(t.AddressesAnswered, n), AddressesExcluded: make([]int, n),
		AddressesDenied: make([]int, n), KnownSilent: listOf(t.KnownSilent, n),
	}
	for i, p := range s.Ranges {
		tries := 0
		size := 1 << (32 - p.Bits())
		for a, k := p.Addr(), 0; k < size; k++ {
			switch {
			case skipped[a]:
			case !in0[a] || !inAny(a, in.Ranges) || inAny(a, in.Exclusions):
				c.AddressesExcluded[i]++
			case own[a] || inAny(a, in.LeftOut) || (in.Refusal != nil && in.Refusal(a) != ""):
				c.AddressesDenied[i]++
			default:
				tries++
			}
			a = a.Next()
		}
		c.Planned[i] = max(tries*ports, c.Tried[i])
	}
	if in.OneNumber || !slices.Equal(in.Ranges, s.Ranges) {
		c = oneNumber(c)
	}
	return c
}

// listOf is l when it holds n numbers, else n zeros: a list saved for other
// ranges says nothing about these.
func listOf(l []int, n int) []int {
	if len(l) == n {
		return slices.Clone(l)
	}
	return make([]int, n)
}

// oneNumber sums every list of c into one number for the whole search.
func oneNumber(c health.Counts) health.Counts {
	one := func(l []int) []int { return []int{sum(l)} }
	return health.Counts{
		Planned: one(c.Planned), Tried: one(c.Tried), Certificates: one(c.Certificates),
		TLSWithoutCertificate: one(c.TLSWithoutCertificate), OpenWithoutTLS: one(c.OpenWithoutTLS),
		Refused: one(c.Refused), NoAnswer: one(c.NoAnswer), OwnErrors: one(c.OwnErrors),
		NameAttempts: one(c.NameAttempts), NamesLeftOut: one(c.NamesLeftOut),
		AddressesAnswered: one(c.AddressesAnswered), AddressesExcluded: one(c.AddressesExcluded),
		AddressesDenied: one(c.AddressesDenied), KnownSilent: one(c.KnownSilent),
	}
}

func sum(l []int) (n int) {
	for _, v := range l {
		n += v
	}
	return n
}
