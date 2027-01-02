package health_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/health"
	"github.com/uvamai/meiscope-collector/internal/submit/submittest"
)

const (
	scopeA = "0b6c3c1e-6f55-4f7e-9d2a-1f3e5a7b9c01"
	scopeB = "0b6c3c1e-6f55-4f7e-9d2a-1f3e5a7b9c02"
)

var t0 = time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)

func at(d time.Duration) *time.Time { t := t0.Add(d); return &t }

func one(n int) []int { return []int{n} }

// counts is a search of two ranges: 10 and 6 attempts planned.
func counts(tried0, tried1 int) health.Counts {
	return health.Counts{
		Planned: []int{10, 6}, Tried: []int{tried0, tried1},
		Certificates: []int{tried0, 0}, TLSWithoutCertificate: []int{0, 0}, OpenWithoutTLS: []int{0, 0},
		Refused: []int{0, tried1}, NoAnswer: []int{0, 0}, OwnErrors: []int{0, 0},
		NameAttempts: []int{0, 0}, NamesLeftOut: []int{0, 0},
		AddressesAnswered: []int{1, 0}, AddressesExcluded: []int{0, 1}, AddressesDenied: []int{0, 0}, KnownSilent: []int{0, 0},
	}
}

// full is a report with every part.
func full() health.Report {
	hours := 3
	expired, lost := int64(4), int64(5)
	return health.Report{
		SentAt: t0, Version: "0.6.0-rc.1",
		Buffer:  &health.Buffer{State: "ok", Bytes: 4096, MaxBytes: 1 << 30, OldestHours: &hours},
		Sender:  health.Sender{State: "ok", Since: t0.Add(-time.Hour)},
		Streams: []health.Stream{{Kind: "scan", State: "ok", Waiting: 3}, {Kind: "ct", State: "retrying", Waiting: 0}},
		Side:    &health.Side{NotMasked: 1, Future: 2, Refused: 3}, ExpiredTotal: &expired, LostToDamage: &lost,
		Clock: &health.Clock{Confirmed: true, OffsetSeconds: -2},
		Scans: health.Scans{State: "ok", Since: t0.Add(-time.Hour), Accepted: 2, LastAttempt: at(-time.Minute), LastSuccess: at(-time.Minute), LastFinished: at(-2 * time.Minute)},
		Searches: []health.Search{
			{ScopeID: scopeA, Version: 3, State: "running", StartedAt: at(-time.Hour), Counts: counts(4, 2), BlocksTooSmall: 1},
			{ScopeID: scopeB, Version: 1, State: "finished", StartedAt: at(-48 * time.Hour), EndedAt: at(-47 * time.Hour), Counts: counts(10, 6)},
		},
		NotAllowed: &health.NotAllowed{AllowLine: "ok", DenyLine: "missing", Scopes: []health.NotAllowedScope{
			{ScopeID: scopeA, Version: 3, Total: 3, Denied: []int{0, 4}, AlwaysRefused: []int{7}},
		}},
	}
}

// minimal is a report with only what is required (0.13.1): nothing that is
// not measured is there.
func minimal() health.Report {
	return health.Report{
		SentAt: t0, Version: "dev",
		Sender: health.Sender{State: "mode_unknown", Since: t0},
		Scans:  health.Scans{State: "no_scope", Since: t0},
	}
}

// TestEncodedReportMatchesTheContract: what Encode makes is a valid HealthReport
// of the vendored contract (or of MEISCOPE_CONTRACT), with nothing null.
func TestEncodedReportMatchesTheContract(t *testing.T) {
	spec, err := submittest.LoadSpec(submittest.SpecPath())
	if err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]health.Report{"full": full(), "minimal": minimal()} {
		b, err := health.Encode(r)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := spec.Validate("HealthReport", b); err != nil {
			t.Errorf("%s: %v\n%s", name, err, b)
		}
		if bytes.Contains(b, []byte("null")) {
			t.Errorf("%s: a field is null: %s", name, b)
		}
	}
}

// TestEncodeRefusesWhatTheCoreRefuses: each rule the core checks is checked here
// first, so a report the core would refuse is never sent. The error names the
// field and never a value.
func TestEncodeRefusesWhatTheCoreRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*health.Report)
		field  string
	}{
		"version text":           {func(r *health.Report) { r.Version = "host01" }, "version"},
		"buffer word":            {func(r *health.Report) { r.Buffer.State = "fine" }, "buffer.state"},
		"buffer too large":       {func(r *health.Report) { r.Buffer.Bytes = 1<<40 + 1 }, "buffer.bytes"},
		"blocked without reason": {func(r *health.Report) { r.Sender.State = "blocked" }, "sender.blocked_reason"},
		"reason without blocked": {func(r *health.Report) { r.Sender.BlockedReason = "other" }, "sender.blocked_reason"},
		"stream twice":           {func(r *health.Report) { r.Streams[1].Kind = "scan" }, "streams[1].kind"},
		"three streams":          {func(r *health.Report) { r.Streams = append(r.Streams, r.Streams[0]) }, "streams"},
		"refused without reason": {func(r *health.Report) { r.Scans.State = "scope_refused" }, "scans.refused_reason"},
		"negative count":         {func(r *health.Report) { r.Side.Future = -1 }, "side.future"},
		"offset unconfirmed":     {func(r *health.Report) { r.Clock.Confirmed = false }, "clock.offset_seconds"},
		"time before 1970":       {func(r *health.Report) { r.Scans.LastAttempt = &time.Time{} }, "scans.last_attempt"},
		"search id":              {func(r *health.Report) { r.Searches[0].ScopeID = "10.0.0.1" }, "searches[0].scope_id"},
		"stopped without reason": {func(r *health.Report) { r.Searches[0].State = "stopped" }, "searches[0].stop_reason"},
		"finished not all tried": {func(r *health.Report) { r.Searches[1].Counts = counts(9, 6) }, "searches[1].counts.tried"},
		"incomplete all tried":   {func(r *health.Report) { r.Searches[1].State = "finished_incomplete" }, "searches[1].counts.tried"},
		"ended before started":   {func(r *health.Report) { r.Searches[1].EndedAt = at(-49 * time.Hour) }, "searches[1].ended_at"},
		"not allowed started":    {func(r *health.Report) { r.Searches[0].State = "not_allowed" }, "searches[0].started_at"},
		"two current":            {func(r *health.Report) { r.Searches[1].State, r.Searches[1].EndedAt = "running", nil }, "searches"},
		"six results":            {func(r *health.Report) { r.Searches[0].Counts.Refused[1] = 1 }, "searches[0].counts.tried[1]"},
		"more tried than planned": {func(r *health.Report) {
			c := &r.Searches[0].Counts
			c.Tried[1], c.Refused[1] = 7, 7
		}, "searches[0].counts.tried[1]"},
		"lists of two lengths":  {func(r *health.Report) { r.Searches[0].Counts.KnownSilent = one(0) }, "searches[0].counts.known_silent"},
		"addresses over 65536":  {func(r *health.Report) { r.Searches[0].Counts.AddressesExcluded = []int{65536, 1} }, "searches[0].counts.addresses_excluded"},
		"blocks over 288":       {func(r *health.Report) { r.Searches[0].BlocksSkipped = 289 }, "searches[0].blocks_skipped"},
		"position twice":        {func(r *health.Report) { r.NotAllowed.Scopes[0].NotInAllow = []int{4} }, "not_allowed.scopes[0].total"},
		"positions not rising":  {func(r *health.Report) { r.NotAllowed.Scopes[0].Denied = []int{4, 0} }, "not_allowed.scopes[0].denied[1]"},
		"more than total":       {func(r *health.Report) { r.NotAllowed.Scopes[0].Total = 2 }, "not_allowed.scopes[0].total"},
		"scopes while unread":   {func(r *health.Report) { r.NotAllowed.DenyLine = "unreadable" }, "not_allowed.scopes"},
		"left out with room":    {func(r *health.Report) { r.NotAllowed.ScopesLeftOut = 1 }, "not_allowed.scopes_left_out"},
		"scope twice":           {func(r *health.Report) { r.NotAllowed.Scopes = append(r.NotAllowed.Scopes, r.NotAllowed.Scopes[0]) }, "not_allowed.scopes[1].scope_id"},
		"setting word":          {func(r *health.Report) { r.NotAllowed.AllowLine = "/etc/x" }, "not_allowed.allow_line"},
		"position over the end": {func(r *health.Report) { r.NotAllowed.Scopes[0].AlwaysRefused = []int{20000} }, "not_allowed.scopes[0].always_refused[0]"},
	} {
		r := full()
		c.change(&r)
		b, err := health.Encode(r)
		if !errors.Is(err, health.ErrInvalid) || b != nil {
			t.Errorf("%s: not refused: %v", name, err)
			continue
		}
		if !strings.Contains(err.Error(), c.field+":") {
			t.Errorf("%s: the error does not name %s: %v", name, c.field, err)
		}
		for _, value := range []string{"host01", "10.0.0.1", "/etc/x", "fine"} {
			if strings.Contains(err.Error(), value) {
				t.Errorf("%s: the error quotes a value: %v", name, err)
			}
		}
	}
}

// TestEncodeRefusesALargeReport: a report above 16 KiB is not encoded.
func TestEncodeRefusesALargeReport(t *testing.T) {
	r := full()
	r.NotAllowed.Scopes = nil
	for i := range 32 {
		sc := health.NotAllowedScope{ScopeID: scopeA[:len(scopeA)-2] + string(rune('a'+i/10)) + string(rune('0'+i%10)), Version: 1, Total: 20000}
		for p := range 100 {
			sc.Denied = append(sc.Denied, 19000+p)
		}
		r.NotAllowed.Scopes = append(r.NotAllowed.Scopes, sc)
	}
	if err := health.Check(r); err != nil {
		t.Fatalf("the report itself must be valid: %v", err)
	}
	if b, err := health.Encode(r); !errors.Is(err, health.ErrInvalid) || b != nil {
		t.Errorf("a report of more than %d bytes was encoded: %d bytes, %v", health.MaxBytes, len(b), err)
	}
}

// TestUnmeasuredPartsAreAbsent (0.13.1): a part the collector does not
// measure is left out of the body, never sent as zero or empty.
func TestUnmeasuredPartsAreAbsent(t *testing.T) {
	b, err := health.Encode(minimal())
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"buffer", "streams", "side", "expired_total", "lost_to_damage", "clock"} {
		if v, ok := got[k]; ok {
			t.Errorf("%s is sent although it is not measured: %s", k, v)
		}
	}
	for _, k := range []string{"sent_at", "version", "sender", "scans"} {
		if _, ok := got[k]; !ok {
			t.Errorf("required %s is missing", k)
		}
	}
}
