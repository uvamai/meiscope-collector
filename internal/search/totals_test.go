package search

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// resultOf gives each address a result by its second byte, so every result
// occurs in both ranges and own errors never come twenty in a row.
func resultOf(a netip.Addr) ProbeOutcome {
	switch a.As4()[1] % 6 {
	case 0:
		return ProbeOutcome{Outcome: submit.OutcomeCertSeen}
	case 1:
		return ProbeOutcome{Outcome: submit.OutcomeTLSFailed}
	case 2:
		return ProbeOutcome{Outcome: submit.OutcomeReached}
	case 3:
		return ProbeOutcome{Outcome: submit.OutcomeRefused}
	case 4:
		return ProbeOutcome{Outcome: submit.OutcomeTimeout}
	default:
		return ProbeOutcome{OwnError: true}
	}
}

// TestTotalsCountEachResultPerRange: a whole sweep over two ranges counts
// every place once, in its own range, under its own result; own errors are
// tried. The totals survive a save and a load.
func TestTotalsCountEachResultPerRange(t *testing.T) {
	addrs := addrsN(32) // 10.0.0.1 .. 10.31.0.1
	ranges := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/12"), netip.MustParsePrefix("10.16.0.0/12")}
	clk := clock.NewFake(time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC))
	r := newRunner(baseOptions(clk, func(_ context.Context, a netip.Addr, _ int) ProbeOutcome {
		return resultOf(a)
	}, &obsSink{}), fixedSecret(), addrs, []int{443, 636})
	st, _, err := r.Run(context.Background(), State{Secret: fixedSecret(), Ranges: ranges, Addresses: addrs, Ports: []int{443, 636}, TrialPassed: true})
	if err != nil {
		t.Fatal(err)
	}
	want := Totals{}
	for range ranges {
		want.Tried = append(want.Tried, 0)
		want.Certificates = append(want.Certificates, 0)
		want.TLSWithoutCertificate = append(want.TLSWithoutCertificate, 0)
		want.OpenWithoutTLS = append(want.OpenWithoutTLS, 0)
		want.Refused = append(want.Refused, 0)
		want.NoAnswer = append(want.NoAnswer, 0)
		want.OwnErrors = append(want.OwnErrors, 0)
	}
	for _, a := range addrs {
		i := rangeOf(ranges, a)
		for range 2 { // two ports
			want.Tried[i]++
			list := [][]int{want.Certificates, want.TLSWithoutCertificate, want.OpenWithoutTLS, want.Refused, want.NoAnswer, want.OwnErrors}
			list[a.As4()[1]%6][i]++
		}
	}
	check := func(what string, got *Totals) {
		t.Helper()
		if got == nil {
			t.Fatalf("%s: no totals", what)
		}
		for _, l := range []struct {
			name      string
			got, want []int
		}{
			{"tried", got.Tried, want.Tried},
			{"certificates", got.Certificates, want.Certificates},
			{"tls_without_certificate", got.TLSWithoutCertificate, want.TLSWithoutCertificate},
			{"open_without_tls", got.OpenWithoutTLS, want.OpenWithoutTLS},
			{"refused", got.Refused, want.Refused},
			{"no_answer", got.NoAnswer, want.NoAnswer},
			{"own_errors", got.OwnErrors, want.OwnErrors},
		} {
			if len(l.got) != len(l.want) {
				t.Fatalf("%s: %s has %d numbers, want %d", what, l.name, len(l.got), len(l.want))
			}
			for i := range l.want {
				if l.got[i] != l.want[i] {
					t.Fatalf("%s: %s %v, want %v", what, l.name, l.got, l.want)
				}
			}
		}
	}
	check("after the sweep", st.Totals)
	path := filepath.Join(t.TempDir(), "search.json")
	if err := st.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	check("after a load", loaded.Totals)
}

// TestTotalsCountTheTrial: the trial's attempts are counted; waiting after it
// adds nothing.
func TestTotalsCountTheTrial(t *testing.T) {
	addrs := addrsN(200) // trial = 2 places
	ranges := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	clk := clock.NewFake(time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC))
	r := newRunner(baseOptions(clk, func(_ context.Context, _ netip.Addr, _ int) ProbeOutcome {
		return ProbeOutcome{Outcome: submit.OutcomeCertSeen}
	}, &obsSink{}), fixedSecret(), addrs, []int{443})
	st, rep, err := r.Run(context.Background(), State{Secret: fixedSecret(), Ranges: ranges, Addresses: addrs, Ports: []int{443}})
	if err != nil {
		t.Fatal(err)
	}
	if st.Totals == nil || st.Totals.Tried[0] != rep.Attempts || st.Totals.Certificates[0] != rep.Attempts || rep.Attempts != r.trialSize() {
		t.Fatalf("totals %+v after the trial, report attempts %d, trial %d", st.Totals, rep.Attempts, r.trialSize())
	}
}

// TestTotalsLeaveOutAddressesOutsideTheRanges: an address in no range is
// never counted, and the lists stay one per range.
func TestTotalsLeaveOutAddressesOutsideTheRanges(t *testing.T) {
	st := State{Ranges: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}}
	st.countAttempt(netip.MustParseAddr("192.0.2.1"), 443, ProbeOutcome{Outcome: submit.OutcomeCertSeen}, t0())
	if st.Totals != nil {
		t.Fatalf("an address outside the ranges was counted: %+v", st.Totals)
	}
	st.countAttempt(netip.MustParseAddr("10.0.0.9"), 443, ProbeOutcome{Outcome: submit.OutcomeTimeout}, t0())
	if st.Totals == nil || len(st.Totals.Tried) != 1 || st.Totals.Tried[0] != 1 || st.Totals.NoAnswer[0] != 1 {
		t.Fatalf("totals %+v", st.Totals)
	}
}

// wantStopReason fails unless the search stopped for the reason given.
func wantStopReason(t *testing.T, st State, reason string) {
	t.Helper()
	if !st.Stopped || st.StopReason != reason {
		t.Fatalf("stopped %v for %q, want stopped for %q", st.Stopped, st.StopReason, reason)
	}
}

// TestTrialCheckStopsWithItsReason: one silent address among few that
// answered stops the search for the trial check; a person's continue clears
// the reason with the stop.
func TestTrialCheckStopsWithItsReason(t *testing.T) {
	addrs := addrsN(4)
	r := newRunner(baseOptions(clock.NewFake(t0()), nil, &obsSink{}), fixedSecret(), addrs, []int{443})
	st := State{TrialAnsweredTotal: 4, TrialFailed: addrs[:1]}
	if err := r.finishTrial(&st, &Report{}); err != nil {
		t.Fatal(err)
	}
	wantStopReason(t, st, StopTrialCheck)
	Continue(&st)
	if st.Stopped || st.StopReason != "" {
		t.Fatalf("after continue: stopped %v, reason %q", st.Stopped, st.StopReason)
	}
}

// TestTotalsAnsweredAndKnownSilent: an address that answers on two ports is
// one answered address; a failed handshake is an answer; an endpoint found
// earlier that does not respond now is known silent, one that answers is
// not. The first contact and the end are set, in that order.
func TestTotalsAnsweredAndKnownSilent(t *testing.T) {
	addrs := addrsN(8)
	ranges := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	clk := clock.NewFake(t0())
	r := newRunner(baseOptions(clk, func(_ context.Context, a netip.Addr, _ int) ProbeOutcome {
		switch a.As4()[1] % 4 {
		case 0:
			return ProbeOutcome{Outcome: submit.OutcomeCertSeen}
		case 1:
			return ProbeOutcome{Outcome: submit.OutcomeTLSFailed}
		default:
			return ProbeOutcome{Outcome: submit.OutcomeTimeout}
		}
	}, &obsSink{}), fixedSecret(), addrs, []int{443, 636})
	earlier := []Endpoint{{Addr: addrs[0], Port: 443}, {Addr: addrs[2], Port: 443}, {Addr: addrs[3], Port: 636}}
	st, _, err := r.Run(context.Background(), State{Secret: fixedSecret(), Ranges: ranges, Addresses: addrs, Ports: []int{443, 636}, TrialPassed: true, Endpoints: earlier})
	if err != nil {
		t.Fatal(err)
	}
	tt := st.Totals
	if tt == nil || tt.Tried[0] != 16 {
		t.Fatalf("totals %+v", tt)
	}
	if tt.AddressesAnswered[0] != 4 {
		t.Fatalf("addresses answered %d, want 4 (two with a certificate, two with a failed handshake, each on two ports)", tt.AddressesAnswered[0])
	}
	// A failed handshake is answered, never a certificate (ruled 2 Jan): only
	// the two addresses with a certificate (index 0 and 4) are certified.
	if tt.Certificates[0] != 4 || tt.TLSWithoutCertificate[0] != 4 || len(tt.Certified) != 1 || tt.Certified[0] != 0x11 {
		t.Fatalf("certificates %d, tls without certificate %d, certified %08b: want 4, 4, 00010001",
			tt.Certificates[0], tt.TLSWithoutCertificate[0], tt.Certified)
	}
	if tt.KnownSilent[0] != 2 {
		t.Fatalf("known silent %d, want 2 (%v answers, %v and %v do not)", tt.KnownSilent[0], earlier[0], earlier[1], earlier[2])
	}
	if tt.FirstContact.Before(t0()) || tt.FirstContact.IsZero() || tt.Ended.Before(tt.FirstContact) || st.Secret != [32]byte{} {
		t.Fatalf("first contact %v, ended %v: want both set, from %v on, in that order", tt.FirstContact, tt.Ended, t0())
	}
}
