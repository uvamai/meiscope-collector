package search

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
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
	// Windows has no POSIX mode bits (every file reads 0666); the secret is
	// protected there by the rights of the state directory, not the file mode.
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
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

// TestStateRoundTripTrialAndHealth: the trial and health fields survive a save
// and load.
func TestStateRoundTripTrialAndHealth(t *testing.T) {
	s := testState()
	s.TrialAnswered = []netip.Addr{addr("10.20.0.5")}
	s.TrialWaitUntil = time.Date(2026, 12, 29, 8, 10, 0, 0, time.UTC)
	s.TrialSilent = map[netip.Addr]time.Time{addr("10.20.0.5"): time.Date(2026, 12, 29, 8, 11, 0, 0, time.UTC)}
	s.HealthLastCheck = time.Date(2026, 12, 29, 8, 1, 0, 0, time.UTC)
	s.SkippedAt = map[netip.Prefix]time.Time{mustPrefix("10.20.1.0/24"): time.Date(2026, 12, 29, 8, 2, 0, 0, time.UTC)}

	dir := t.TempDir()
	path := filepath.Join(dir, "search.json")
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.TrialAnswered) != 1 || got.TrialAnswered[0] != addr("10.20.0.5") {
		t.Fatalf("trial_answered lost: %+v", got.TrialAnswered)
	}
	if !got.TrialWaitUntil.Equal(s.TrialWaitUntil) || len(got.TrialSilent) != 1 || !got.HealthLastCheck.Equal(s.HealthLastCheck) {
		t.Fatalf("trial/health fields lost: %+v", got)
	}
	if len(got.SkippedAt) != 1 {
		t.Fatalf("skipped_at lost: %+v", got.SkippedAt)
	}
}

// TestStartMissingFileStartsFresh: a missing position file starts a new search
// with a new secret and a new trial.
func TestStartMissingFileStartsFresh(t *testing.T) {
	now := t0()
	ranges := []netip.Prefix{mustPrefix("10.20.0.0/24")}
	ports := []int{443}
	addrs := Addresses(ranges, nil)
	st, err := Start(State{}, ErrMissing, ranges, ports, addrs, now, "")
	if err != nil {
		t.Fatal(err)
	}
	if st.Secret == [32]byte{} || st.TrialPassed {
		t.Fatalf("a fresh search has no secret or a passed trial: %+v", st)
	}
	if !st.LastStart.Equal(now) || !slicesEqualAddr(st.Addresses, addrs) {
		t.Fatalf("fresh search lost its start or addresses: %+v", st)
	}
}

// TestStartDamagedStaysStopped: a damaged position file keeps the search
// stopped until a person continues it.
func TestStartDamagedStaysStopped(t *testing.T) {
	st, err := Start(State{}, ErrDamaged, nil, nil, nil, t0(), "")
	if err != nil {
		t.Fatal(err)
	}
	wantStopReason(t, st, StopStateDamaged)
	if !st.Stopped {
		t.Fatalf("a damaged file did not stop the search: %+v", st)
	}
}

// TestStartSameJobContinues: the same job goes on at its position, whatever the
// interval.
func TestStartSameJobContinues(t *testing.T) {
	s := testState() // 10.20.0.0/22, ports 443/636
	s.Step = 7
	now := t0().Add(time.Hour) // well within the interval
	st, err := Start(s, nil, []netip.Prefix{mustPrefix("10.20.0.0/22")}, []int{443, 636}, s.Addresses, now, "")
	if err != nil {
		t.Fatal(err)
	}
	if st.Step != 7 {
		t.Fatalf("the same job did not go on at its position: %+v", st)
	}
}

// TestStartDifferentJobRefusedWhileRunning: a different job while a search is
// active is refused.
func TestStartDifferentJobRefusedWhileRunning(t *testing.T) {
	s := testState() // secret set, so an active search
	_, err := Start(s, nil, []netip.Prefix{mustPrefix("10.30.0.0/24")}, []int{443}, nil, t0(), "")
	if !errors.Is(err, ErrSearchRunning) {
		t.Fatalf("a second order was not refused: %v", err)
	}
}

// TestStartDifferentJobInterval: after the interval a different job starts
// fresh; before it, it is refused.
func TestStartDifferentJobInterval(t *testing.T) {
	s := testState()
	s.Secret = [32]byte{} // the previous search finished
	now := t0()           // same day: interval not passed
	ranges := []netip.Prefix{mustPrefix("10.30.0.0/24")}
	addrs := Addresses(ranges, nil)
	if _, err := Start(s, nil, ranges, []int{443}, addrs, now, ""); !errors.Is(err, ErrIntervalNotPassed) {
		t.Fatalf("a new search within a day was not refused: %v", err)
	}
	st, err := Start(s, nil, ranges, []int{443}, addrs, now.Add(24*time.Hour), "")
	if err != nil {
		t.Fatal(err)
	}
	if st.Secret == [32]byte{} || st.TrialPassed {
		t.Fatalf("a new search after the interval did not start fresh: %+v", st)
	}
}

// TestLoadRefusesLinkAndHugeFile: search.json that is a link, or larger
// than MaxPositionFile, is damaged (the search stays stopped), not read.
func TestLoadRefusesLinkAndHugeFile(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.json")
	if err := (State{OrderID: "o"}).Save(good); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "search.json")
	if err := os.Symlink(good, link); err != nil {
		t.Skipf("no links here: %v", err)
	}
	if _, err := Load(link); !errors.Is(err, ErrDamaged) {
		t.Fatalf("a link in place of search.json: %v, want ErrDamaged", err)
	}
	huge := filepath.Join(dir, "huge.json")
	// Valid JSON, only too long: the size alone must refuse it.
	if err := os.WriteFile(huge, append([]byte(`{"order_id":"o"}`), bytes.Repeat([]byte(" "), MaxPositionFile)...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(huge); !errors.Is(err, ErrDamaged) {
		t.Fatalf("a file over %d bytes: %v, want ErrDamaged", MaxPositionFile, err)
	}
}
