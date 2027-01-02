// Package health builds the body of POST /collector/v1/health (contract
// 0.11.0, schema HealthReport; 0.13.1 for the optional parts) and checks it
// before it leaves the host.
//
// A report holds numbers, times, ids the core issued and words from fixed
// lists: no host name, no address, no path, no error text and no key
// material. The types here cannot carry anything else, and Encode refuses a
// report that breaks a rule of the contract, so the core never has to refuse
// one: a report that is not sent does no harm, because the next one holds
// the same totals.
package health

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"
)

// MaxBytes is the core's limit on the body (16 KiB).
const MaxBytes = 16 << 10

// Limits of the schema.
const (
	maxSearches      = 2
	maxSearchRanges  = 32
	maxAttempts      = 262144
	maxNames         = 1048576 // 65536 addresses with 16 names each
	maxAddresses     = 65536
	maxBlocks        = 288
	maxScopesListed  = 32
	maxScopesLeftOut = 100000
	maxScopeEntries  = 20000
	maxPositions     = 100
	maxStreams       = 2
	maxResults       = 1000000000
	maxBufferBytes   = 1 << 40
	maxOldestHours   = 10000
	maxClockOffset   = 10000000000
	maxScopes        = 10000
	maxVersionLen    = 24
)

// versionPattern is HealthReport.version: no other text fits in.
var versionPattern = regexp.MustCompile(`\A(dev|(0|[1-9][0-9]{0,3})(\.(0|[1-9][0-9]{0,3})){2}(-(alpha|beta|rc)(\.?[0-9]{1,3})?)?)\z`)

// Report is HealthReport. Buffer, Streams, Side, ExpiredTotal, LostToDamage
// and Clock are nil when the collector does not measure them (0.13.1): absent
// means not measured, never zero, and no filler value is ever sent.
type Report struct {
	SentAt       time.Time   `json:"sent_at"`
	Version      string      `json:"version"`
	Buffer       *Buffer     `json:"buffer,omitempty"`
	Sender       Sender      `json:"sender"`
	Streams      []Stream    `json:"streams,omitempty"`
	Side         *Side       `json:"side,omitempty"`
	ExpiredTotal *int64      `json:"expired_total,omitempty"`
	LostToDamage *int64      `json:"lost_to_damage,omitempty"`
	Clock        *Clock      `json:"clock,omitempty"`
	Scans        Scans       `json:"scans"`
	Searches     []Search    `json:"searches,omitempty"`
	NotAllowed   *NotAllowed `json:"not_allowed,omitempty"`
}

// Buffer is BufferState.
type Buffer struct {
	State       string `json:"state"`
	Bytes       int64  `json:"bytes"`
	MaxBytes    int64  `json:"max_bytes"`
	OldestHours *int   `json:"oldest_hours,omitempty"`
}

// Sender is SenderState.
type Sender struct {
	State         string    `json:"state"`
	Since         time.Time `json:"since"`
	BlockedReason string    `json:"blocked_reason,omitempty"`
}

// Stream is StreamState.
type Stream struct {
	Kind    string `json:"kind"`
	State   string `json:"state"`
	Waiting int64  `json:"waiting"`
}

// Side is SideCounts.
type Side struct {
	NotMasked int64 `json:"not_masked"`
	Future    int64 `json:"future"`
	Refused   int64 `json:"refused"`
}

// Clock is ClockState.
type Clock struct {
	Confirmed     bool  `json:"confirmed"`
	OffsetSeconds int64 `json:"offset_seconds"`
}

// Scans is ScansState.
type Scans struct {
	State         string     `json:"state"`
	Since         time.Time  `json:"since"`
	Accepted      int        `json:"accepted"`
	Refused       int        `json:"refused"`
	RefusedReason string     `json:"refused_reason,omitempty"`
	LastAttempt   *time.Time `json:"last_attempt,omitempty"`
	LastSuccess   *time.Time `json:"last_success,omitempty"`
	LastFinished  *time.Time `json:"last_finished,omitempty"`
}

// Search is SearchReport.
type Search struct {
	ScopeID            string     `json:"scope_id"`
	Version            int64      `json:"version"`
	State              string     `json:"state"`
	StopReason         string     `json:"stop_reason,omitempty"`
	StartedAt          *time.Time `json:"started_at,omitempty"`
	EndedAt            *time.Time `json:"ended_at,omitempty"`
	Counts             Counts     `json:"counts"`
	BlocksTooSmall     int        `json:"blocks_too_small,omitempty"`
	BlocksMostlySilent int        `json:"blocks_mostly_silent,omitempty"`
	BlocksSkipped      int        `json:"blocks_skipped,omitempty"`
	BlocksLeftOut      int        `json:"blocks_left_out,omitempty"`
}

// Counts is SearchCounts: every list has one number per range, or exactly
// one for the whole search.
type Counts struct {
	Planned               []int `json:"planned"`
	Tried                 []int `json:"tried"`
	Certificates          []int `json:"certificates"`
	TLSWithoutCertificate []int `json:"tls_without_certificate"`
	OpenWithoutTLS        []int `json:"open_without_tls"`
	Refused               []int `json:"refused"`
	NoAnswer              []int `json:"no_answer"`
	OwnErrors             []int `json:"own_errors"`
	NameAttempts          []int `json:"name_attempts"`
	NamesLeftOut          []int `json:"names_left_out"`
	AddressesAnswered     []int `json:"addresses_answered"`
	AddressesExcluded     []int `json:"addresses_excluded"`
	AddressesDenied       []int `json:"addresses_denied"`
	KnownSilent           []int `json:"known_silent"`
}

// NotAllowed is NotAllowedReport.
type NotAllowed struct {
	AllowLine     string            `json:"allow_line"`
	DenyLine      string            `json:"deny_line"`
	Scopes        []NotAllowedScope `json:"scopes"`
	ScopesLeftOut int               `json:"scopes_left_out,omitempty"`
}

// NotAllowedScope is NotAllowedScope: positions in the scope, never an address.
type NotAllowedScope struct {
	ScopeID       string `json:"scope_id"`
	Version       int64  `json:"version"`
	Total         int    `json:"total"`
	Denied        []int  `json:"denied"`
	AlwaysRefused []int  `json:"always_refused"`
	NotInAllow    []int  `json:"not_in_allow"`
}

// The words of the fixed lists.
var (
	bufferStates  = []string{"ok", "full", "disk_low", "unavailable", "unsupported_state"}
	senderStates  = []string{"ok", "retrying", "stopped", "blocked", "metadata_only", "mode_unknown", "server_too_old", "hashes_refused"}
	blockReasons  = []string{"setting_missing", "init_missing", "mark_unreadable", "key_missing", "key_mismatch", "rewrite_failed", "other"}
	streamKinds   = []string{"scan", "ct"}
	streamStates  = []string{"ok", "retrying", "limited", "core_error", "refused", "waiting_for_core", "unsupported_state"}
	scansStates   = []string{"ok", "paused", "no_scope", "scope_refused", "blocked"}
	refuseReasons = []string{"signature", "unknown_key", "version", "validity", "list_unreadable", "keys_unreadable", "other"}
	searchStates  = []string{"not_allowed", "trial", "waiting_after_trial", "running", "outside_window", "stopped", "finished", "finished_incomplete"}
	stopReasons   = []string{"person", "health_check", "no_known_server", "trial_check", "cannot_reach_network", "repeated_restarts", "state_damaged"}
	settingStates = []string{"ok", "missing", "unreadable"}
)

// uuidPattern is a scope id as the core issues it.
var uuidPattern = regexp.MustCompile(`\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z`)

// ErrInvalid wraps every rule a report breaks. Its text names the field,
// never a value.
var ErrInvalid = errors.New("health report not valid")

// Encode checks r and returns its body. A report that breaks a rule, or is
// larger than MaxBytes, is not encoded.
func Encode(r Report) ([]byte, error) {
	if r.NotAllowed != nil { // required lists are [], never null
		na := *r.NotAllowed
		na.Scopes = make([]NotAllowedScope, len(r.NotAllowed.Scopes))
		for i, sc := range r.NotAllowed.Scopes {
			for _, l := range []*[]int{&sc.Denied, &sc.AlwaysRefused, &sc.NotInAllow} {
				if *l == nil {
					*l = []int{}
				}
			}
			na.Scopes[i] = sc
		}
		r.NotAllowed = &na
	}
	if err := Check(r); err != nil {
		return nil, err
	}
	r.SentAt = r.SentAt.UTC()
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxBytes {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrInvalid, MaxBytes)
	}
	return b, nil
}

// Check applies the rules of the contract that the core checks.
func Check(r Report) error {
	if err := check(r); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return nil
}

func check(r Report) error {
	if len(r.Version) > maxVersionLen || !versionPattern.MatchString(r.Version) {
		return errors.New("version: not a version of the collector")
	}
	if err := checkParts(r); err != nil {
		return err
	}
	if len(r.Searches) > maxSearches {
		return fmt.Errorf("searches: at most %d", maxSearches)
	}
	ended := 0
	for i := range r.Searches {
		if err := checkSearch(&r.Searches[i]); err != nil {
			return fmt.Errorf("searches[%d].%w", i, err)
		}
		if r.Searches[i].EndedAt != nil {
			ended++
		}
	}
	if len(r.Searches) > 0 && (ended == maxSearches || len(r.Searches)-ended > 1) {
		return errors.New("searches: at most one current and one finished")
	}
	if r.NotAllowed != nil {
		if err := checkNotAllowed(r.NotAllowed); err != nil {
			return fmt.Errorf("not_allowed.%w", err)
		}
	}
	return nil
}

func checkParts(r Report) error {
	if len(r.Streams) > maxStreams {
		return fmt.Errorf("streams: at most %d", maxStreams)
	}
	seen := map[string]bool{}
	for i, st := range r.Streams {
		switch {
		case !slices.Contains(streamKinds, st.Kind) || !slices.Contains(streamStates, st.State):
			return fmt.Errorf("streams[%d]: not a known word", i)
		case seen[st.Kind]:
			return fmt.Errorf("streams[%d].kind: is there twice", i)
		}
		seen[st.Kind] = true
		if err := within(fmt.Sprintf("streams[%d].waiting", i), st.Waiting, 0, maxResults); err != nil {
			return err
		}
	}
	if err := checkMeasured(r); err != nil {
		return err
	}
	switch {
	case !slices.Contains(senderStates, r.Sender.State):
		return errors.New("sender.state: not a known word")
	case (r.Sender.State == "blocked") != (r.Sender.BlockedReason != ""):
		return errors.New("sender.blocked_reason: must be present exactly when state is blocked")
	case r.Sender.BlockedReason != "" && !slices.Contains(blockReasons, r.Sender.BlockedReason):
		return errors.New("sender.blocked_reason: not a known word")
	case !slices.Contains(scansStates, r.Scans.State):
		return errors.New("scans.state: not a known word")
	case (r.Scans.State == "scope_refused") != (r.Scans.RefusedReason != ""):
		return errors.New("scans.refused_reason: must be present exactly when state is scope_refused")
	case r.Scans.RefusedReason != "" && !slices.Contains(refuseReasons, r.Scans.RefusedReason):
		return errors.New("scans.refused_reason: not a known word")
	}
	for _, t := range []struct {
		name string
		at   *time.Time
	}{
		{"sent_at", &r.SentAt},
		{"sender.since", &r.Sender.Since},
		{"scans.since", &r.Scans.Since},
		{"scans.last_attempt", r.Scans.LastAttempt},
		{"scans.last_success", r.Scans.LastSuccess},
		{"scans.last_finished", r.Scans.LastFinished},
	} {
		if err := inTime(t.name, t.at); err != nil {
			return err
		}
	}
	return errors.Join(
		within("scans.accepted", r.Scans.Accepted, 0, maxScopes),
		within("scans.refused", r.Scans.Refused, 0, maxScopes),
	)
}

// checkMeasured checks the parts a collector may leave out (0.13.1) when
// they are there.
func checkMeasured(r Report) error {
	var errs []error
	if b := r.Buffer; b != nil {
		if !slices.Contains(bufferStates, b.State) {
			return errors.New("buffer.state: not a known word")
		}
		oldest := 0
		if b.OldestHours != nil {
			oldest = *b.OldestHours
		}
		errs = append(errs,
			within("buffer.bytes", b.Bytes, 0, maxBufferBytes),
			within("buffer.max_bytes", b.MaxBytes, 0, maxBufferBytes),
			within("buffer.oldest_hours", oldest, 0, maxOldestHours))
	}
	if sd := r.Side; sd != nil {
		errs = append(errs,
			within("side.not_masked", sd.NotMasked, 0, maxResults),
			within("side.future", sd.Future, 0, maxResults),
			within("side.refused", sd.Refused, 0, maxResults))
	}
	if r.ExpiredTotal != nil {
		errs = append(errs, within("expired_total", *r.ExpiredTotal, 0, maxResults))
	}
	if r.LostToDamage != nil {
		errs = append(errs, within("lost_to_damage", *r.LostToDamage, 0, maxResults))
	}
	if c := r.Clock; c != nil {
		if !c.Confirmed && c.OffsetSeconds != 0 {
			return errors.New("clock.offset_seconds: 0 when not confirmed")
		}
		errs = append(errs, within("clock.offset_seconds", c.OffsetSeconds, -maxClockOffset, maxClockOffset))
	}
	return errors.Join(errs...)
}

func checkSearch(s *Search) error {
	finished := s.State == "finished" || s.State == "finished_incomplete"
	switch {
	case !uuidPattern.MatchString(s.ScopeID):
		return errors.New("scope_id: not an id")
	case s.Version < 1:
		return errors.New("version: must be at least 1")
	case !slices.Contains(searchStates, s.State):
		return errors.New("state: not a known word")
	case (s.State == "stopped") != (s.StopReason != ""):
		return errors.New("stop_reason: must be present exactly when state is stopped")
	case s.StopReason != "" && !slices.Contains(stopReasons, s.StopReason):
		return errors.New("stop_reason: not a known word")
	case finished != (s.EndedAt != nil):
		return errors.New("ended_at: must be present exactly when the search has finished")
	case finished && s.StartedAt == nil:
		return errors.New("started_at: required when the search has finished")
	case s.State == "not_allowed" && s.StartedAt != nil:
		return errors.New("started_at: must be absent when state is not_allowed")
	case finished && s.EndedAt.Before(*s.StartedAt):
		return errors.New("ended_at: must not be before started_at")
	}
	if err := errors.Join(inTime("started_at", s.StartedAt), inTime("ended_at", s.EndedAt)); err != nil {
		return err
	}
	if err := checkCounts(&s.Counts); err != nil {
		return fmt.Errorf("counts.%w", err)
	}
	switch all := sum(s.Counts.Tried) == sum(s.Counts.Planned); {
	case s.State == "finished" && !all:
		return errors.New("counts.tried: must equal planned when state is finished")
	case s.State == "finished_incomplete" && all:
		return errors.New("counts.tried: must be less than planned when state is finished_incomplete")
	}
	return errors.Join(
		within("blocks_too_small", s.BlocksTooSmall, 0, maxBlocks),
		within("blocks_mostly_silent", s.BlocksMostlySilent, 0, maxBlocks),
		within("blocks_skipped", s.BlocksSkipped, 0, maxBlocks),
		within("blocks_left_out", s.BlocksLeftOut, 0, maxBlocks),
	)
}

func checkCounts(c *Counts) error {
	length := len(c.Planned)
	if length < 1 || length > maxSearchRanges {
		return fmt.Errorf("planned: must hold 1 to %d numbers", maxSearchRanges)
	}
	for _, l := range []struct {
		name string
		list []int
		most int
	}{
		{"planned", c.Planned, maxAttempts},
		{"tried", c.Tried, maxAttempts},
		{"certificates", c.Certificates, maxAttempts},
		{"tls_without_certificate", c.TLSWithoutCertificate, maxAttempts},
		{"open_without_tls", c.OpenWithoutTLS, maxAttempts},
		{"refused", c.Refused, maxAttempts},
		{"no_answer", c.NoAnswer, maxAttempts},
		{"own_errors", c.OwnErrors, maxAttempts},
		{"name_attempts", c.NameAttempts, maxAttempts},
		{"names_left_out", c.NamesLeftOut, maxNames},
		{"addresses_answered", c.AddressesAnswered, maxAddresses},
		{"addresses_excluded", c.AddressesExcluded, maxAddresses},
		{"addresses_denied", c.AddressesDenied, maxAddresses},
		{"known_silent", c.KnownSilent, maxAddresses},
	} {
		if len(l.list) != length {
			return fmt.Errorf("%s: must be as long as planned", l.name)
		}
		for i, n := range l.list {
			if err := within(fmt.Sprintf("%s[%d]", l.name, i), n, 0, l.most); err != nil {
				return err
			}
		}
	}
	for i := range c.Planned {
		if c.Tried[i] > c.Planned[i] {
			return fmt.Errorf("tried[%d]: more than planned", i)
		}
		if c.Certificates[i]+c.TLSWithoutCertificate[i]+c.OpenWithoutTLS[i]+c.Refused[i]+c.NoAnswer[i]+c.OwnErrors[i] != c.Tried[i] {
			return fmt.Errorf("tried[%d]: the six results do not add up to it", i)
		}
	}
	if sum(c.Planned)+sum(c.NameAttempts) > maxAttempts {
		return fmt.Errorf("planned: with name_attempts more than %d in the whole search", maxAttempts)
	}
	if sum(c.NameAttempts)+sum(c.NamesLeftOut) > maxNames {
		return fmt.Errorf("names_left_out: with name_attempts more than %d in the whole search", maxNames)
	}
	for _, l := range []struct {
		name string
		list []int
	}{
		{"addresses_answered", c.AddressesAnswered},
		{"addresses_excluded", c.AddressesExcluded},
		{"addresses_denied", c.AddressesDenied},
		{"known_silent", c.KnownSilent},
	} {
		if sum(l.list) > maxAddresses {
			return fmt.Errorf("%s: more than %d in the whole search", l.name, maxAddresses)
		}
	}
	return nil
}

func checkNotAllowed(n *NotAllowed) error {
	switch {
	case !slices.Contains(settingStates, n.AllowLine):
		return errors.New("allow_line: not a known word")
	case !slices.Contains(settingStates, n.DenyLine):
		return errors.New("deny_line: not a known word")
	case len(n.Scopes) > maxScopesListed:
		return fmt.Errorf("scopes: at most %d", maxScopesListed)
	case n.DenyLine == "unreadable" && len(n.Scopes) > 0:
		return errors.New("scopes: must be empty while deny_line is unreadable")
	case n.ScopesLeftOut > 0 && len(n.Scopes) < maxScopesListed:
		return errors.New("scopes_left_out: must be 0 while scopes has room")
	}
	if err := within("scopes_left_out", n.ScopesLeftOut, 0, maxScopesLeftOut); err != nil {
		return err
	}
	seen := map[string]bool{}
	for i := range n.Scopes {
		sc := &n.Scopes[i]
		if seen[sc.ScopeID] {
			return fmt.Errorf("scopes[%d].scope_id: is there twice", i)
		}
		seen[sc.ScopeID] = true
		if err := checkScope(sc); err != nil {
			return fmt.Errorf("scopes[%d].%w", i, err)
		}
	}
	return nil
}

func checkScope(sc *NotAllowedScope) error {
	switch {
	case !uuidPattern.MatchString(sc.ScopeID):
		return errors.New("scope_id: not an id")
	case sc.Version < 1:
		return errors.New("version: must be at least 1")
	}
	if err := within("total", sc.Total, 1, maxScopeEntries); err != nil {
		return err
	}
	var all []int
	for _, l := range []struct {
		name string
		list []int
	}{{"denied", sc.Denied}, {"always_refused", sc.AlwaysRefused}, {"not_in_allow", sc.NotInAllow}} {
		for i, p := range l.list {
			if err := within(fmt.Sprintf("%s[%d]", l.name, i), p, 0, maxScopeEntries-1); err != nil {
				return err
			}
			if i > 0 && p <= l.list[i-1] {
				return fmt.Errorf("%s[%d]: not in rising order", l.name, i)
			}
		}
		all = append(all, l.list...)
	}
	if len(all) > maxPositions || len(all) > sc.Total {
		return fmt.Errorf("total: at most %d positions, and never more than total", maxPositions)
	}
	slices.Sort(all)
	if len(slices.Compact(all)) != len(sc.Denied)+len(sc.AlwaysRefused)+len(sc.NotInAllow) {
		return errors.New("total: a position is there with two reasons")
	}
	return nil
}

func inTime(name string, at *time.Time) error {
	if at != nil && (at.Unix() < 0 || at.UTC().Year() >= 2200) {
		return fmt.Errorf("%s: must be from 1970 to 2199", name)
	}
	return nil
}

func within[N int | int64](name string, n, lo, hi N) error {
	if n < lo || n > hi {
		return fmt.Errorf("%s: out of its limits", name)
	}
	return nil
}

func sum(list []int) (n int) {
	for _, v := range list {
		n += v
	}
	return n
}
