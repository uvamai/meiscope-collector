package search

import (
	"net/netip"
	"time"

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
	// AddressesAnswered counts, per range, the addresses that answered on
	// any port (a refused connection or a failed handshake is an answer); KnownSilent the
	// endpoints found by an earlier search that did not respond now.
	AddressesAnswered []int `json:"addresses_answered"`
	KnownSilent       []int `json:"known_silent"`
	// Answered marks, one bit per address of State.Addresses (same index),
	// the addresses already counted as answered, so a second port does not
	// count an address again.
	Answered []byte `json:"answered,omitempty"`
	// Certified marks, one bit per address of State.Addresses (same index),
	// the addresses that gave a certificate in this search: the "seen now" of
	// the block judge at the finish (judgeBlocks). It is never reported per
	// address.
	Certified []byte `json:"certified,omitempty"`
	// FirstContact is when the search made its first attempt; Ended when
	// every place was attempted. Both are zero until then.
	FirstContact time.Time `json:"first_contact,omitzero"`
	Ended        time.Time `json:"ended,omitzero"`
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

// countAttempt adds one attempt at place (a, port), made at now, to the
// totals: its result, or an own error. The lists are made the length of
// Ranges when they are not.
func (s *State) countAttempt(a netip.Addr, port int, out ProbeOutcome, now time.Time) {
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
			AddressesAnswered: make([]int, n), KnownSilent: make([]int, n),
			Answered: make([]byte, (len(s.Addresses)+7)/8),
		}
		s.Totals = t
	}
	if t.FirstContact.IsZero() {
		t.FirstContact = now
	}
	// Any answer counts here, a failed TLS handshake too: something answered
	// (TCP answered, TLS failed; ruled 2 Jan). It is never a certificate.
	if !out.OwnError && (out.answered() || out.Outcome == submit.OutcomeTLSFailed) {
		if k, ok := s.addrIndex(a); ok && k/8 < len(t.Answered) && t.Answered[k/8]&(1<<(k%8)) == 0 {
			t.Answered[k/8] |= 1 << (k % 8)
			t.AddressesAnswered[i]++
		}
	}
	if !out.OwnError && !out.responded() && s.knownPlace(a, port) {
		t.KnownSilent[i]++
	}
	t.Tried[i]++
	switch {
	case out.OwnError:
		t.OwnErrors[i]++
	case out.Outcome == submit.OutcomeCertSeen:
		t.Certificates[i]++
		if k, ok := s.addrIndex(a); ok {
			if n := (len(s.Addresses) + 7) / 8; len(t.Certified) != n {
				t.Certified = make([]byte, n)
			}
			if k/8 < len(t.Certified) {
				t.Certified[k/8] |= 1 << (k % 8)
			}
		}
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

// addrIndex is the index of a in State.Addresses. The index is built once per
// loaded state and never saved.
func (s *State) addrIndex(a netip.Addr) (int, bool) {
	if s.index == nil {
		s.index = make(map[netip.Addr]int, len(s.Addresses))
		for k, x := range s.Addresses {
			s.index[x] = k
		}
	}
	k, ok := s.index[a]
	return k, ok
}

// knownPlace reports whether (a, port) is an endpoint found before this state
// was loaded or first counted. An endpoint the search finds later is not in
// it, and needs not be: each place is contacted once.
func (s *State) knownPlace(a netip.Addr, port int) bool {
	if s.known == nil {
		s.known = make(map[netip.AddrPort]bool, len(s.Endpoints))
		for _, e := range s.Endpoints {
			s.known[placeOf(e.Addr, e.Port)] = true
		}
	}
	return s.known[placeOf(a, port)]
}
