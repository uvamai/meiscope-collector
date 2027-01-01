package search

import (
	"net/netip"

	"github.com/uvamai/meiscope-collector/internal/submit"
)

// Totals are the results of one search, one number per range of
// State.Ranges (same index), kept in search.json so the health report shows
// them after a restart. A place counts once: the trial, the sweep and the
// health check's seeding each contact a place at most once. Contacting an
// address again (the trial's second look, the health check) is not an attempt
// and is not counted. A place a local line forbade sent nothing and is not
// counted either.
type Totals struct {
	Tried                 []int `json:"tried"`
	Certificates          []int `json:"certificates"`
	TLSWithoutCertificate []int `json:"tls_without_certificate"`
	OpenWithoutTLS        []int `json:"open_without_tls"`
	Refused               []int `json:"refused"`
	NoAnswer              []int `json:"no_answer"`
	OwnErrors             []int `json:"own_errors"`
}

// rangeOf is the index in ranges of the first range holding a, or -1.
func rangeOf(ranges []netip.Prefix, a netip.Addr) int {
	for i, p := range ranges {
		if p.Contains(a) {
			return i
		}
	}
	return -1
}

// countAttempt adds one attempt at a to the totals: its result, or an own
// error. The lists are made the length of Ranges when they are not.
func (s *State) countAttempt(a netip.Addr, out ProbeOutcome) {
	i := rangeOf(s.Ranges, a)
	if i < 0 {
		return // not in the order's ranges: never planned, never counted
	}
	t := s.Totals
	if t == nil || len(t.Tried) != len(s.Ranges) {
		n := len(s.Ranges)
		t = &Totals{
			Tried: make([]int, n), Certificates: make([]int, n), TLSWithoutCertificate: make([]int, n),
			OpenWithoutTLS: make([]int, n), Refused: make([]int, n), NoAnswer: make([]int, n), OwnErrors: make([]int, n),
		}
		s.Totals = t
	}
	t.Tried[i]++
	switch {
	case out.OwnError:
		t.OwnErrors[i]++
	case out.Outcome == submit.OutcomeCertSeen:
		t.Certificates[i]++
	case out.Outcome == submit.OutcomeTLSFailed:
		t.TLSWithoutCertificate[i]++
	case out.Outcome == submit.OutcomeReached:
		t.OpenWithoutTLS[i]++
	case out.Outcome == submit.OutcomeRefused:
		t.Refused[i]++
	default: // a timeout: nothing answered
		t.NoAnswer[i]++
	}
}

// The reasons a search stops until a person continues it, in the contract's
// words (SearchReport.stop_reason).
const (
	StopHealthCheck        = "health_check"
	StopNoKnownServer      = "no_known_server"
	StopTrialCheck         = "trial_check"
	StopCannotReachNetwork = "cannot_reach_network"
	StopRepeatedRestarts   = "repeated_restarts"
	StopStateDamaged       = "state_damaged"
)

// stop stops the search until a person continues it, for the reason given.
func (s *State) stop(reason string) {
	s.Stopped, s.StopReason = true, reason
}
