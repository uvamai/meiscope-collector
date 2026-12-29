package search

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func set(addrs ...string) map[netip.Addr]bool {
	m := map[netip.Addr]bool{}
	for _, a := range addrs {
		m[addr(a)] = true
	}
	return m
}

func places(addrs ...string) []Place {
	var ps []Place
	for i, a := range addrs {
		ps = append(ps, Place{Addr: addr(a), Port: 443, At: time.Unix(1000+int64(i), 0).UTC()})
	}
	return ps
}

// A block with a good baseline and no silence reports nothing and keeps its
// new baseline.
func TestSilentGoodBlock(t *testing.T) {
	baseline := []netip.Addr{addr("10.20.0.1"), addr("10.20.0.2"), addr("10.20.0.3"), addr("10.20.0.4")}
	r := Silent(baseline, set("10.20.0.1", "10.20.0.2", "10.20.0.3", "10.20.0.4"), nil)
	if !r.Good || r.TooSmall || len(r.Silences) != 0 {
		t.Fatalf("all answered: %+v", r)
	}
	if !slices.Equal(r.NewBaseline, baseline) {
		t.Fatalf("new baseline %v, want %v", r.NewBaseline, baseline)
	}
}

// A block where at most half of the baseline is silent is good, and its
// silent places (also outside the baseline) are reported.
func TestSilentGoodBlockReportsSilences(t *testing.T) {
	baseline := []netip.Addr{addr("10.20.0.1"), addr("10.20.0.2"), addr("10.20.0.3"), addr("10.20.0.4")}
	// 10.20.0.1 and 10.20.0.2 silent now; 10.20.0.9 is a silent place outside
	// the baseline and must still be reported.
	r := Silent(baseline, set("10.20.0.3", "10.20.0.4"),
		places("10.20.0.1", "10.20.0.2", "10.20.0.9"))
	if !r.Good {
		t.Fatalf("half silent: not good: %+v", r)
	}
	if len(r.Silences) != 3 {
		t.Fatalf("%d silences, want 3 (both baseline silences and the outside one)", len(r.Silences))
	}
	if len(r.NewBaseline) != 2 {
		t.Fatalf("new baseline has %d, want 2", len(r.NewBaseline))
	}
}

// A block where more than half the baseline is silent is mostly silent:
// nothing is sent and the baseline stays.
func TestSilentMostlySilent(t *testing.T) {
	baseline := []netip.Addr{addr("10.20.0.1"), addr("10.20.0.2"), addr("10.20.0.3"), addr("10.20.0.4")}
	r := Silent(baseline, set("10.20.0.4"), places("10.20.0.1", "10.20.0.2", "10.20.0.3"))
	if r.Good || r.TooSmall || len(r.Silences) != 0 {
		t.Fatalf("three of four silent: %+v", r)
	}
	if len(r.NewBaseline) != 0 {
		t.Fatalf("baseline changed: %v", r.NewBaseline)
	}
}

// A block that is good because as many addresses gave a certificate now as the
// baseline has, even though the baseline set changed (client computers).
func TestSilentGoodByCount(t *testing.T) {
	baseline := []netip.Addr{addr("10.20.0.1"), addr("10.20.0.2"), addr("10.20.0.3"), addr("10.20.0.4")}
	// All four old ones silent, but four new ones answered: the network works.
	r := Silent(baseline, set("10.20.0.11", "10.20.0.12", "10.20.0.13", "10.20.0.14"), places("10.20.0.1", "10.20.0.2", "10.20.0.3", "10.20.0.4"))
	if !r.Good {
		t.Fatalf("as many answers as the baseline: not good: %+v", r)
	}
	if len(r.NewBaseline) != 4 {
		t.Fatalf("new baseline %v, want 4", r.NewBaseline)
	}
}

// A block whose baseline has fewer than four addresses is too small: nothing
// is sent, and whatever gave a certificate now becomes the new baseline.
func TestSilentTooSmall(t *testing.T) {
	r := Silent([]netip.Addr{addr("10.20.0.1")}, set("10.20.0.1", "10.20.0.2"), places("10.20.0.3"))
	if !r.TooSmall || r.Good || len(r.Silences) != 0 {
		t.Fatalf("too small: %+v", r)
	}
	if !slices.Equal(r.NewBaseline, []netip.Addr{addr("10.20.0.1"), addr("10.20.0.2")}) {
		t.Fatalf("new baseline %v", r.NewBaseline)
	}
}

// Summary counts blocks as too small, mostly silent or (by default) good, and
// a skipped block is folded in by the caller.
func TestSummary(t *testing.T) {
	var s Summary
	s.Add(Result{TooSmall: true})
	s.Add(Result{Good: true})
	s.Add(Result{})
	s.Skipped++
	if s.Total != 3 || s.TooSmall != 1 || s.MostlySilent != 1 || s.Skipped != 1 {
		t.Fatalf("summary %+v", s)
	}
}
