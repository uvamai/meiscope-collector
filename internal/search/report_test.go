package search

import (
	"context"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/health"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/submit"
	"github.com/uvamai/meiscope-collector/internal/submit/submittest"
)

const reportScope = "0b6c3c1e-6f55-4f7e-9d2a-1f3e5a7b9c0a"

var reportNow = time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func adr(s string) netip.Addr   { return netip.MustParseAddr(s) }

// refuseOnly refuses exactly the addresses given, as the collector's deny line.
func refuseOnly(addrs ...netip.Addr) func(netip.Addr) string {
	return func(a netip.Addr) string {
		if slices.Contains(addrs, a) {
			return health.ReasonDenied
		}
		return ""
	}
}

// zeros is a Totals of n ranges with nothing counted.
func zeros(n int) *Totals {
	z := func() []int { return make([]int, n) }
	return &Totals{
		Tried: z(), Certificates: z(), TLSWithoutCertificate: z(), OpenWithoutTLS: z(),
		Refused: z(), NoAnswer: z(), OwnErrors: z(), AddressesAnswered: z(), KnownSilent: z(),
	}
}

// encodeWith puts the searches into an otherwise minimal health report and
// checks it against the contract, as the core will.
func encodeWith(t *testing.T, searches []health.Search) {
	t.Helper()
	r := health.Report{
		SentAt: reportNow, Version: "dev",
		Sender: health.Sender{State: "ok", Since: reportNow},
		Scans:  health.Scans{State: "ok", Since: reportNow}, Searches: searches,
	}
	b, err := health.Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := submittest.LoadSpec(submittest.SpecPath())
	if err != nil {
		t.Fatal(err)
	}
	if err := spec.Validate("HealthReport", b); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
}

// TestReportCountsPlannedPerRange: planned is, per range, the addresses the
// search tries times the ports the order still holds. An address the order
// leaves out (then or now) counts as excluded, one the settings refuse or the
// collector's own as denied, and the first and last address of a /24 in
// neither. The ids come from the order, the results from the totals.
func TestReportCountsPlannedPerRange(t *testing.T) {
	ranges := []netip.Prefix{pfx("10.0.0.0/30"), pfx("10.0.1.0/24")}
	st := State{
		Ranges: ranges, Ports: []int{443, 8443}, Addresses: Addresses(ranges, []netip.Prefix{pfx("10.0.0.3/32")}),
		Secret: fixedSecret(), LastStart: reportNow.Add(-time.Hour), TrialPassed: true, Totals: zeros(2),
	}
	st.Totals.Tried[0], st.Totals.Certificates[0] = 2, 2
	st.Totals.Tried[1], st.Totals.Refused[1], st.Totals.NoAnswer[1] = 5, 3, 2
	st.Totals.AddressesAnswered[1], st.Totals.KnownSilent[1] = 3, 1
	st.Totals.FirstContact = reportNow.Add(-50 * time.Minute)
	in := ReportInput{
		ScopeID: reportScope, Version: 6, Ranges: ranges,
		Exclusions: []netip.Prefix{pfx("10.0.0.3/32"), pfx("10.0.1.7/32")}, // 10.0.1.7 is new
		Ports:      []int{443},                                             // 8443 was taken out
		Refusal:    refuseOnly(adr("10.0.1.9")), Own: []netip.Addr{adr("10.0.1.10")}, Now: reportNow,
	}
	r := st.Report(in)
	c := r.Counts
	for _, l := range []struct {
		name      string
		got, want []int
	}{
		{"planned", c.Planned, []int{3, 251}},
		{"tried", c.Tried, []int{2, 5}},
		{"certificates", c.Certificates, []int{2, 0}},
		{"refused", c.Refused, []int{0, 3}},
		{"no_answer", c.NoAnswer, []int{0, 2}},
		{"addresses_excluded", c.AddressesExcluded, []int{1, 1}},
		{"addresses_denied", c.AddressesDenied, []int{0, 2}},
		{"addresses_answered", c.AddressesAnswered, []int{0, 3}},
		{"known_silent", c.KnownSilent, []int{0, 1}},
		{"name_attempts", c.NameAttempts, []int{0, 0}},
		{"names_left_out", c.NamesLeftOut, []int{0, 0}},
	} {
		if !slices.Equal(l.got, l.want) {
			t.Errorf("%s = %v, want %v", l.name, l.got, l.want)
		}
	}
	if r.ScopeID != reportScope || r.Version != 6 || r.State != wordRunning || r.StartedAt == nil || !r.StartedAt.Equal(st.Totals.FirstContact) || r.EndedAt != nil {
		t.Fatalf("report = %+v", r)
	}
	encodeWith(t, []health.Search{r})
}

// TestReportPlannedNeverBelowTried: a place tried before the order took it out
// was planned when it was tried.
func TestReportPlannedNeverBelowTried(t *testing.T) {
	ranges := []netip.Prefix{pfx("10.0.0.0/30")}
	st := State{Ranges: ranges, Ports: []int{443}, Addresses: Addresses(ranges, nil), Secret: fixedSecret(), LastStart: reportNow, Totals: zeros(1)}
	st.Totals.Tried[0], st.Totals.NoAnswer[0] = 4, 4
	in := ReportInput{ScopeID: reportScope, Version: 1, Ranges: ranges, Ports: []int{443}, Exclusions: []netip.Prefix{pfx("10.0.0.0/31")}, Now: reportNow}
	if c := st.Report(in).Counts; c.Planned[0] != 4 || c.AddressesExcluded[0] != 2 {
		t.Fatalf("planned %v excluded %v, want 4 and 2", c.Planned, c.AddressesExcluded)
	}
}

// TestReportOneNumber: the lists hold one number for the whole search when
// the collector asks for it, and when the order's ranges are no longer the
// ranges the search started with.
func TestReportOneNumber(t *testing.T) {
	ranges := []netip.Prefix{pfx("10.0.0.0/30"), pfx("10.0.1.0/30")}
	st := State{Ranges: ranges, Ports: []int{443}, Addresses: Addresses(ranges, nil), Secret: fixedSecret(), LastStart: reportNow, Totals: zeros(2)}
	st.Totals.Tried[0], st.Totals.Tried[1], st.Totals.NoAnswer[0], st.Totals.NoAnswer[1] = 1, 2, 1, 2
	in := ReportInput{ScopeID: reportScope, Version: 1, Ranges: ranges, Ports: []int{443}, Now: reportNow}
	if c := st.Report(in).Counts; len(c.Planned) != 2 {
		t.Fatalf("per range: %v", c.Planned)
	}
	in.OneNumber = true
	if c := st.Report(in).Counts; !slices.Equal(c.Planned, []int{8}) || !slices.Equal(c.Tried, []int{3}) {
		t.Fatalf("one number: planned %v tried %v", c.Planned, c.Tried)
	}
	// The order dropped the second range: its 4 addresses are excluded now,
	// and its 2 attempts made before stay planned.
	in.OneNumber, in.Ranges = false, ranges[:1]
	c := st.Report(in).Counts
	if !slices.Equal(c.Planned, []int{6}) || !slices.Equal(c.AddressesExcluded, []int{4}) || !slices.Equal(c.Tried, []int{3}) {
		t.Fatalf("narrowed: planned %v excluded %v tried %v", c.Planned, c.AddressesExcluded, c.Tried)
	}
}

// TestReportStateWords: the state word follows the state in the contract's
// order: finished, then not allowed, stopped (with its reason, or person for a
// pause), outside the window, waiting after the trial, the trial, running.
func TestReportStateWords(t *testing.T) {
	ranges := []netip.Prefix{pfx("10.0.0.0/30")}
	base := func() State {
		return State{Ranges: ranges, Ports: []int{443}, Addresses: Addresses(ranges, nil), Secret: fixedSecret(), LastStart: reportNow.Add(-time.Hour), TrialPassed: true}
	}
	in := ReportInput{ScopeID: reportScope, Version: 2, Ranges: ranges, Ports: []int{443}, Now: reportNow}
	closed := scope.ScanPolicy{Windows: []scope.Window{{Start: "01:00", End: "02:00"}}}
	for _, c := range []struct {
		name         string
		st           func() State
		in           func(ReportInput) ReportInput
		state, about string
	}{
		{"running", base, nil, wordRunning, ""},
		{"trial", func() State { s := base(); s.TrialPassed = false; return s }, nil, wordTrial, ""},
		{"waiting", func() State {
			s := base()
			s.TrialPassed, s.TrialWaitUntil = false, reportNow.Add(5*time.Minute)
			return s
		}, nil, wordWaitingAfterTrial, ""},
		{"wait over", func() State {
			s := base()
			s.TrialPassed, s.TrialWaitUntil = false, reportNow.Add(-time.Second)
			return s
		}, nil, wordTrial, ""},
		{
			"outside window", func() State { s := base(); s.TrialPassed = false; return s },
			func(i ReportInput) ReportInput { i.Policy = closed; return i }, wordOutsideWindow, "",
		},
		{"person", base, func(i ReportInput) ReportInput { i.PausedByPerson, i.Policy = true, closed; return i }, wordStopped, stopPerson},
		{
			"stopped", func() State { s := base(); s.stop(StopHealthCheck); return s },
			func(i ReportInput) ReportInput { i.PausedByPerson = true; return i }, wordStopped, StopHealthCheck,
		},
		{
			"not allowed", func() State { s := base(); s.stop(StopTrialCheck); return s },
			func(i ReportInput) ReportInput { i.NotAllowed = true; return i }, wordNotAllowed, "",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			i := in
			if c.in != nil {
				i = c.in(in)
			}
			st := c.st()
			st.Totals = zeros(1)
			st.Totals.FirstContact = reportNow.Add(-time.Minute)
			r := st.Report(i)
			if r.State != c.state || r.StopReason != c.about {
				t.Fatalf("state %q reason %q, want %q %q", r.State, r.StopReason, c.state, c.about)
			}
			if (r.StartedAt == nil) != (c.state == wordNotAllowed) {
				t.Fatalf("started_at = %v in state %s", r.StartedAt, r.State)
			}
			encodeWith(t, []health.Search{r})
		})
	}
}

// TestReportFinished: a search that ended is finished when every planned
// attempt was made and finished_incomplete otherwise, with both times; one
// that ended without any contact started when it was allowed to.
func TestReportFinished(t *testing.T) {
	ranges := []netip.Prefix{pfx("10.0.0.0/31")}
	in := ReportInput{ScopeID: reportScope, Version: 2, Ranges: ranges, Ports: []int{443}, Now: reportNow}
	st := State{Ranges: ranges, Ports: []int{443}, Addresses: Addresses(ranges, nil), LastStart: reportNow.Add(-2 * time.Hour), Totals: zeros(1)}
	st.Totals.FirstContact, st.Totals.Ended = reportNow.Add(-time.Hour), reportNow.Add(-time.Minute)
	st.Totals.Tried[0], st.Totals.Certificates[0] = 2, 2
	r := st.Report(in)
	if r.State != wordFinished || !r.StartedAt.Equal(st.Totals.FirstContact) || !r.EndedAt.Equal(st.Totals.Ended) {
		t.Fatalf("report = %+v", r)
	}
	st.Totals.Tried[0], st.Totals.Certificates[0] = 1, 1
	if r := st.Report(in); r.State != wordFinishedIncomplete {
		t.Fatalf("state = %s, want finished_incomplete", r.State)
	}
	in.Refusal = refuseOnly(adr("10.0.0.0"), adr("10.0.0.1"))
	none := State{Ranges: ranges, Ports: []int{443}, Addresses: Addresses(ranges, nil), LastStart: reportNow.Add(-2 * time.Hour)}
	r = none.Report(in)
	if r.State != wordFinished || !r.StartedAt.Equal(none.LastStart) || !r.EndedAt.Equal(none.LastStart) || r.Counts.AddressesDenied[0] != 2 {
		t.Fatalf("no contact: %+v", r)
	}
	encodeWith(t, []health.Search{r})
}

// TestReportMatchesAWholeSweep: after a real sweep that meets a refused
// address, an excluded address and the collector's own address, the report
// says finished: every planned attempt was tried, no more.
func TestReportMatchesAWholeSweep(t *testing.T) {
	ranges := []netip.Prefix{pfx("10.0.0.0/24"), pfx("10.0.1.0/28")}
	exclusions := []netip.Prefix{pfx("10.0.0.5/32")}
	addrs := Addresses(ranges, exclusions)
	denied, mine := adr("10.0.0.9"), adr("10.0.1.3")
	clk := clock.NewFake(reportNow)
	o := baseOptions(clk, func(_ context.Context, a netip.Addr, _ int) ProbeOutcome {
		if a == denied {
			return ProbeOutcome{Refused: true}
		}
		if a.As4()[3]%2 == 0 {
			return ProbeOutcome{Outcome: submit.OutcomeCertSeen}
		}
		return ProbeOutcome{Outcome: submit.OutcomeRefused}
	}, &obsSink{})
	o.SkipAddrs = map[netip.Addr]bool{mine: true}
	ports := []int{443, 636}
	r := newRunner(o, fixedSecret(), addrs, ports)
	st, _, err := r.Run(context.Background(), State{
		Secret: fixedSecret(), Ranges: ranges, Addresses: addrs, Ports: ports, TrialPassed: true,
		LastStart: reportNow, OrderID: reportScope,
	})
	if err != nil {
		t.Fatal(err)
	}
	in := ReportInput{
		ScopeID: reportScope, Version: 3, Ranges: ranges, Exclusions: exclusions, Ports: ports,
		Refusal: refuseOnly(denied), Own: []netip.Addr{mine}, Now: clk.Now(),
	}
	st.KeepFinished(in)
	if st.Finished == nil {
		t.Fatal("the finished search was not kept")
	}
	got := st.Finished.Report
	if got.State != wordFinished || !slices.Equal(got.Counts.Planned, []int{(254 - 2) * 2, 15 * 2}) ||
		!slices.Equal(got.Counts.Tried, got.Counts.Planned) || !slices.Equal(got.Counts.AddressesDenied, []int{1, 1}) ||
		!slices.Equal(got.Counts.AddressesExcluded, []int{1, 0}) {
		t.Fatalf("report = %+v", got)
	}
	encodeWith(t, []health.Search{got})
}

// TestSearchesKeepTheLastFinished: the finished search is kept through a save
// and the start of the next search, and reported after the current one; a
// kept report that breaks the contract's rules is left out alone.
func TestSearchesKeepTheLastFinished(t *testing.T) {
	ranges := []netip.Prefix{pfx("10.0.0.0/31")}
	in := ReportInput{ScopeID: reportScope, Version: 4, Ranges: ranges, Ports: []int{443}, Now: reportNow}
	if got := Searches(State{}, in); got != nil {
		t.Fatalf("no search ever: %+v", got)
	}
	done := State{Ranges: ranges, Ports: []int{443}, Addresses: Addresses(ranges, nil), LastStart: reportNow.Add(-48 * time.Hour), Totals: zeros(1)}
	done.Totals.Tried[0], done.Totals.Certificates[0] = 2, 2
	done.Totals.FirstContact, done.Totals.Ended = done.LastStart, done.LastStart.Add(time.Hour)
	if got := Searches(done, in); len(got) != 1 || got[0].State != wordFinished {
		t.Fatalf("ended, not kept: %+v", got)
	}
	done.KeepFinished(in)
	path := filepath.Join(t.TempDir(), "search.json")
	if err := done.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	// A later order version does not change the kept report.
	later := in
	later.Version, later.Ports = 5, []int{636}
	if got := Searches(loaded, later); len(got) != 1 || got[0].Version != 4 || got[0].State != wordFinished {
		t.Fatalf("ended and kept: %+v", got)
	}

	next, err := Start(loaded, nil, ranges, []int{443}, Addresses(ranges, nil), reportNow, reportScope)
	if err != nil {
		t.Fatal(err)
	}
	if next.Finished == nil {
		t.Fatal("the new search dropped the finished one")
	}
	got := Searches(next, later)
	if len(got) != 2 || got[0].State != wordTrial || got[0].Version != 5 || got[1].State != wordFinished || got[1].Version != 4 {
		t.Fatalf("running and kept: %+v", got)
	}
	encodeWith(t, got)

	next.Finished.Report.State = "finished_but_not_a_word"
	if got := Searches(next, later); len(got) != 1 || got[0].State != wordTrial {
		t.Fatalf("a broken kept report: %+v", got)
	}
	next.KeepFinished(later) // still running: nothing is kept
	if next.Finished.Report.Version != 4 {
		t.Fatal("a running search replaced the kept one")
	}
}

// TestReportInputFromTakesTheMode (M-R2): the input built from an order takes
// OneNumber from the collector's mode, so a hashing collector's report has
// exactly one number in every list, and a collector that sends names keeps one
// per range.
func TestReportInputFromTakesTheMode(t *testing.T) {
	sc := &scope.Scope{ID: reportScope, Version: 3, Search: &scope.Search{Ranges: []string{"10.0.0.0/30", "10.0.1.0/30"}, Ports: []int{443}}}
	ranges := []netip.Prefix{pfx("10.0.0.0/30"), pfx("10.0.1.0/30")}
	st := State{Ranges: ranges, Ports: []int{443}, Addresses: Addresses(ranges, nil), Secret: fixedSecret(), LastStart: reportNow, Totals: zeros(2)}
	for hashed, want := range map[bool]int{true: 1, false: 2} {
		in, err := ReportInputFrom(sc, hashed)
		if err != nil {
			t.Fatal(err)
		}
		in.Now = reportNow
		c := st.Report(in).Counts
		for name, list := range map[string][]int{
			"planned": c.Planned, "tried": c.Tried, "certificates": c.Certificates, "tls_without_certificate": c.TLSWithoutCertificate,
			"open_without_tls": c.OpenWithoutTLS, "refused": c.Refused, "no_answer": c.NoAnswer, "own_errors": c.OwnErrors,
			"name_attempts": c.NameAttempts, "names_left_out": c.NamesLeftOut, "addresses_answered": c.AddressesAnswered,
			"addresses_excluded": c.AddressesExcluded, "addresses_denied": c.AddressesDenied, "known_silent": c.KnownSilent,
		} {
			if len(list) != want {
				t.Errorf("hashed %v: %s has %d numbers, want %d", hashed, name, len(list), want)
			}
		}
	}
}

// TestKeptReportIsOneNumberWhenHashingNow (Sentinel S-R6): a finished search
// kept with one number per range, before hashing was turned on, is sent with
// one number for the whole search once the collector hashes.
func TestKeptReportIsOneNumberWhenHashingNow(t *testing.T) {
	ranges := []netip.Prefix{pfx("10.0.0.0/31"), pfx("10.0.1.0/31")}
	in := ReportInput{ScopeID: reportScope, Version: 4, Ranges: ranges, Ports: []int{443}, Now: reportNow}
	done := State{Ranges: ranges, Ports: []int{443}, Addresses: Addresses(ranges, nil), LastStart: reportNow.Add(-48 * time.Hour), Totals: zeros(2)}
	done.Totals.Tried[0], done.Totals.Tried[1] = 2, 2
	done.Totals.Certificates[0], done.Totals.Certificates[1] = 1, 2
	done.Totals.NoAnswer[0] = 1 // the six results add up to tried
	done.Totals.FirstContact, done.Totals.Ended = done.LastStart, done.LastStart.Add(time.Hour)
	done.KeepFinished(in) // kept while the collector did not hash
	if n := len(done.Finished.Report.Counts.Planned); n != 2 {
		t.Fatalf("kept with %d numbers, want one per range", n)
	}
	for name, st := range map[string]State{"only the kept one": done, "beside a new search": func() State {
		next, err := Start(done, nil, ranges, []int{443}, Addresses(ranges, nil), reportNow, reportScope)
		if err != nil {
			t.Fatal(err)
		}
		return next
	}()} {
		hashed := in
		hashed.OneNumber = true
		got := Searches(st, hashed)
		if len(got) == 0 {
			t.Fatalf("%s: nothing reported", name)
		}
		for _, r := range got {
			c := r.Counts
			for _, l := range [][]int{c.Planned, c.Tried, c.Certificates, c.KnownSilent} {
				if len(l) != 1 {
					t.Fatalf("%s: a hashing collector sends %d numbers: %+v", name, len(l), c)
				}
			}
		}
		if k := got[len(got)-1]; k.State != wordFinished || k.Counts.Certificates[0] != 3 || k.Counts.Tried[0] != 4 {
			t.Fatalf("%s: kept report %+v", name, k)
		}
		encodeWith(t, got)
	}
}

// TestBlocksJudgedAtTheFinish: at the finish every /24 of the search is
// judged against its baseline from the addresses that gave a certificate in
// this search. A block with fewer than four in its baseline is too small and
// takes the new baseline; a block where more than half of the baseline is
// silent is mostly silent and keeps the old one; a skipped or left-out block
// is not judged. The report carries the counts and blocks_left_out, and the
// addresses of a left-out block count in addresses_denied.
func TestBlocksJudgedAtTheFinish(t *testing.T) {
	ranges := []netip.Prefix{pfx("10.20.0.0/24"), pfx("10.20.1.0/24"), pfx("10.20.2.0/24"), pfx("10.20.3.0/24")}
	a := netip.MustParseAddr
	old0 := []netip.Addr{a("10.20.0.1"), a("10.20.0.2"), a("10.20.0.3"), a("10.20.0.4"), a("10.20.0.5"), a("10.20.0.6")}
	st := State{
		Ranges: ranges, Ports: []int{443}, Addresses: Addresses(ranges, nil), LastStart: reportNow.Add(-2 * time.Hour),
		Baselines:     map[netip.Prefix][]netip.Addr{pfx("10.20.0.0/24"): old0, pfx("10.20.9.0/24"): {a("10.20.9.1")}},
		SkippedBlocks: []netip.Prefix{pfx("10.20.2.0/24")},
	}
	at := reportNow.Add(-time.Hour)
	for _, x := range []string{"10.20.0.1", "10.20.0.2", "10.20.1.7"} { // block 0: 2 of 6; block 1: no baseline
		st.countAttempt(a(x), 443, ProbeOutcome{Outcome: submit.OutcomeCertSeen}, at)
	}
	st.countAttempt(a("10.20.0.9"), 443, ProbeOutcome{Outcome: submit.OutcomeTimeout}, at)
	leftOut := []netip.Prefix{pfx("10.20.3.0/24")}
	st.judgeBlocks(leftOut)
	if st.Blocks == nil || st.Blocks.TooSmall != 1 || st.Blocks.MostlySilent != 1 {
		t.Fatalf("block counts %+v, want 1 too small and 1 mostly silent", st.Blocks)
	}
	if got := st.Baselines[pfx("10.20.0.0/24")]; !slices.Equal(got, old0) {
		t.Fatalf("a mostly silent block changed its baseline to %v", got)
	}
	if got := st.Baselines[pfx("10.20.1.0/24")]; !slices.Equal(got, []netip.Addr{a("10.20.1.7")}) {
		t.Fatalf("a too small block took %v, want the certificate-givers now", got)
	}
	if _, ok := st.Baselines[pfx("10.20.9.0/24")]; ok {
		t.Fatalf("the baseline of a block the search no longer holds was kept")
	}

	st.Secret = [32]byte{} // finished
	st.Totals.Ended = reportNow
	in := ReportInput{ScopeID: reportScope, Version: 4, Ranges: ranges, Ports: []int{443}, Now: reportNow, LeftOut: leftOut}
	r := st.Report(in)
	if r.BlocksTooSmall != 1 || r.BlocksMostlySilent != 1 || r.BlocksLeftOut != 1 || r.BlocksSkipped != 1 {
		t.Fatalf("report blocks too_small %d mostly_silent %d left_out %d skipped %d", r.BlocksTooSmall, r.BlocksMostlySilent, r.BlocksLeftOut, r.BlocksSkipped)
	}
	if r.Counts.AddressesDenied[3] != 254 || r.Counts.Planned[3] != 0 {
		t.Fatalf("left-out block: denied %d planned %d, want 254 and 0", r.Counts.AddressesDenied[3], r.Counts.Planned[3])
	}
	if err := health.CheckSearch(r); err != nil {
		t.Fatalf("the report breaks the contract: %v", err)
	}

	// While the search runs, nothing is judged yet.
	running := st
	running.Secret = [32]byte{1}
	if r := running.Report(in); r.BlocksTooSmall != 0 || r.BlocksMostlySilent != 0 {
		t.Fatalf("a running search reports judged blocks: %+v", r)
	}
}

// TestBlockJudgeCountsOnlyCertificates: an address that gave only
// tls_failed answered, but it gave no certificate, so the block judge does
// not count it (ruled 2 Jan: tls_failed is answered, never a certificate).
// Block 0 has a baseline of four that now give only tls_failed: it is mostly
// silent and keeps the old baseline. Block 1 has no baseline and only
// tls_failed answers: it is too small and takes an empty baseline, so none
// is kept. Block 2 shows the allowed case: a certificate is counted.
func TestBlockJudgeCountsOnlyCertificates(t *testing.T) {
	ranges := []netip.Prefix{pfx("10.20.0.0/24"), pfx("10.20.1.0/24"), pfx("10.20.2.0/24")}
	a := netip.MustParseAddr
	old0 := []netip.Addr{a("10.20.0.1"), a("10.20.0.2"), a("10.20.0.3"), a("10.20.0.4")}
	st := State{
		Ranges: ranges, Ports: []int{443}, Addresses: Addresses(ranges, nil), LastStart: reportNow.Add(-2 * time.Hour),
		Baselines: map[netip.Prefix][]netip.Addr{pfx("10.20.0.0/24"): old0},
	}
	at := reportNow.Add(-time.Hour)
	for _, x := range []string{"10.20.0.1", "10.20.0.2", "10.20.0.3", "10.20.0.4", "10.20.1.5"} {
		st.countAttempt(a(x), 443, ProbeOutcome{Outcome: submit.OutcomeTLSFailed}, at)
	}
	st.countAttempt(a("10.20.2.6"), 443, ProbeOutcome{Outcome: submit.OutcomeCertSeen}, at)
	if st.Totals == nil || st.Totals.AddressesAnswered[0] != 4 || st.Totals.AddressesAnswered[1] != 1 {
		t.Fatalf("tls_failed did not count as answered: %+v", st.Totals)
	}
	st.judgeBlocks(nil)
	if st.Blocks == nil || st.Blocks.MostlySilent != 1 || st.Blocks.TooSmall != 2 {
		t.Fatalf("block counts %+v, want 1 mostly silent and 2 too small", st.Blocks)
	}
	if got := st.Baselines[pfx("10.20.0.0/24")]; !slices.Equal(got, old0) {
		t.Fatalf("tls_failed answers replaced the baseline with %v", got)
	}
	if got, ok := st.Baselines[pfx("10.20.1.0/24")]; ok {
		t.Fatalf("a tls_failed address became a baseline: %v", got)
	}
	if got := st.Baselines[pfx("10.20.2.0/24")]; !slices.Equal(got, []netip.Addr{a("10.20.2.6")}) {
		t.Fatalf("the certificate-giver was not taken: %v", got)
	}
}
