package search

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testState() State {
	return State{
		Ranges:    []netip.Prefix{mustPrefix("10.20.0.0/22")},
		Ports:     []int{443, 636},
		Addresses: Addresses([]netip.Prefix{mustPrefix("10.20.0.0/22")}, nil),
		Secret:    fixedSecret(),
		Step:      7,
		LastStart: time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC),
	}
}

// TestStateRoundTrip: the whole state survives a save and load, mode 0600.
func TestStateRoundTrip(t *testing.T) {
	s := testState()
	s.TrialPassed = true
	s.SkippedBlocks = []netip.Prefix{mustPrefix("10.20.1.0/24")}
	s.Pool = []netip.Addr{netip.MustParseAddr("10.20.0.5")}
	s.Endpoints = []Endpoint{{Addr: netip.MustParseAddr("10.20.0.5"), Port: 443, Names: []string{"a.example.test"}}}
	s.Baselines = map[netip.Prefix][]netip.Addr{mustPrefix("10.20.0.0/24"): {netip.MustParseAddr("10.20.0.5")}}

	dir := t.TempDir()
	path := filepath.Join(dir, "search.json")
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o, want 0600", st.Mode().Perm())
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Secret != s.Secret || got.Step != s.Step || got.TrialPassed != s.TrialPassed || got.Stopped != s.Stopped {
		t.Fatalf("round trip lost state: %+v", got)
	}
	if !slicesEqualAddr(got.Addresses, s.Addresses) || len(got.Endpoints) != 1 || len(got.Baselines) != 1 {
		t.Fatalf("round trip lost addresses/endpoints/baselines: %+v", got)
	}
	if got.LastStart != s.LastStart {
		t.Fatalf("last_start %v, want %v", got.LastStart, s.LastStart)
	}
}

// TestStateMissingAndDamaged: a missing file is ErrMissing; a damaged file is
// ErrDamaged and never leaks content.
func TestStateMissingAndDamaged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "search.json")
	if _, err := Load(path); !errors.Is(err, ErrMissing) {
		t.Fatalf("missing file: %v, want ErrMissing", err)
	}
	if err := os.WriteFile(path, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); !errors.Is(err, ErrDamaged) {
		t.Fatalf("damaged file: %v, want ErrDamaged", err)
	}
	// A damaged file that holds an address-shaped secret must not put it in
	// the error text.
	if err := os.WriteFile(path, []byte(`{"secret":"10.20.0.5"`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if !errors.Is(err, ErrDamaged) || strings.Contains(err.Error(), "10.20.0.5") {
		t.Fatalf("damaged file leaked content: %v", err)
	}
}

// TestContinue: the job is the same when nothing was added, so a search goes
// on at its position; anything added makes it a new job.
func TestContinue(t *testing.T) {
	s := testState() // 10.20.0.0/22, ports 443, 636
	if !s.Continue([]netip.Prefix{mustPrefix("10.20.0.0/22")}, []int{443, 636}) {
		t.Fatal("the same job did not continue")
	}
	// Addresses taken out (a narrower range) keep the search going.
	if !s.Continue([]netip.Prefix{mustPrefix("10.20.0.0/24")}, []int{443, 636}) {
		t.Fatal("a narrowed range did not continue")
	}
	// A port taken out keeps the search going.
	if !s.Continue([]netip.Prefix{mustPrefix("10.20.0.0/22")}, []int{443}) {
		t.Fatal("a removed port did not continue")
	}
	// A new range is a new job.
	if s.Continue([]netip.Prefix{mustPrefix("10.20.0.0/22"), mustPrefix("10.30.0.0/24")}, []int{443, 636}) {
		t.Fatal("an added range continued")
	}
	// A widened range is a new job.
	if s.Continue([]netip.Prefix{mustPrefix("10.20.0.0/21")}, []int{443, 636}) {
		t.Fatal("a widened range continued")
	}
	// A new port is a new job.
	if s.Continue([]netip.Prefix{mustPrefix("10.20.0.0/22")}, []int{443, 636, 8443}) {
		t.Fatal("an added port continued")
	}
}

// TestIntervalPassed: a new search may not start within a day of the last.
func TestIntervalPassed(t *testing.T) {
	now := time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC)
	if !(State{}).IntervalPassed(now) {
		t.Fatal("a first search (no last start) is always allowed")
	}
	s := testState() // last start 2026-12-29 08:00
	if s.IntervalPassed(now.Add(-time.Minute)) {
		t.Fatal("a search a minute short of 24h was allowed")
	}
	if !s.IntervalPassed(now) {
		t.Fatal("a search exactly 24h later was refused")
	}
}

// TestMinIntervalPinned: the floor is a day.
func TestMinIntervalPinned(t *testing.T) {
	if MinInterval != 24*time.Hour {
		t.Fatalf("MinInterval %v, want 24h", MinInterval)
	}
}

func slicesEqualAddr(a, b []netip.Addr) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
