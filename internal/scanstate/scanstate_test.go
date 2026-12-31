package scanstate

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/submit"
)

type collectorCase struct {
	Name         string  `json:"name"`
	Known        *uint64 `json:"known"`
	Stopped      bool    `json:"stopped"`
	Paused       bool    `json:"paused"`
	Number       uint64  `json:"number"`
	KnownAfter   *uint64 `json:"known_after"`
	StoppedAfter bool    `json:"stopped_after"`
}

func loadCases(t *testing.T) []collectorCase {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "scope", "testdata", "collector-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Cases []collectorCase `json:"state_number_collector"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	if len(d.Cases) < 20 {
		t.Fatalf("%d shared cases, want the full list", len(d.Cases))
	}
	return d.Cases
}

func same(a, b *uint64) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }

func show(n *uint64) any {
	if n == nil {
		return nil
	}
	return *n
}

// TestSharedCases: every collector case of collector-cases.json.
func TestSharedCases(t *testing.T) {
	for _, c := range loadCases(t) {
		k, s := Step(c.Known, c.Stopped, c.Paused, c.Number)
		if !same(k, c.KnownAfter) || s != c.StoppedAfter {
			t.Errorf("%s: known %v stopped %v, want %v %v", c.Name, show(k), s, show(c.KnownAfter), c.StoppedAfter)
		}
	}
}

// TestSharedCasesSearch: the same cases for search_continue, where stopped is
// a search that stopped itself. The answer has no paused for a search, so the
// cases with paused false apply as they are; a first answer lets no search go
// on by itself.
func TestSharedCasesSearch(t *testing.T) {
	n := 0
	for _, c := range loadCases(t) {
		if c.Paused {
			continue
		}
		n++
		k, s, cont := StepSearch(c.Known, c.Stopped, c.Number)
		want := c.StoppedAfter
		if c.Known == nil {
			want = c.Stopped
		}
		if !same(k, c.KnownAfter) || s != want || cont != (c.Stopped && !want) {
			t.Errorf("%s: known %v stopped %v continue %v, want %v %v", c.Name, show(k), s, cont, show(c.KnownAfter), want)
		}
	}
	if n < 10 {
		t.Fatalf("only %d search cases", n)
	}
}

func clockAt(t time.Time) (func() time.Time, *time.Time) {
	now := t
	return func() time.Time { return now }, &now
}

// TestNoFileNoStop: without pause.json nothing is stopped, and no search may
// start before a valid answer.
func TestNoFileNoStop(t *testing.T) {
	g := Open(t.TempDir(), nil, nil)
	if g.Paused() || g.Damaged() || g.MaySearch(time.Hour) {
		t.Fatalf("paused %v damaged %v maySearch %v; want false, false, false", g.Paused(), g.Damaged(), g.MaySearch(time.Hour))
	}
}

// TestDamagedFileIsPaused: a pause.json that cannot be understood is a stop.
func TestDamagedFileIsPaused(t *testing.T) {
	for name, content := range map[string]string{
		"not json":       "{",
		"wrong version":  `{"version":2}`,
		"number too big": `{"version":1,"known":9007199254740992}`,
		"empty":          "",
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, FileName), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		var told []bool
		g := Open(dir, nil, func(p bool) { told = append(told, p) })
		if !g.Paused() || !g.Damaged() || len(told) == 0 || !told[0] {
			t.Errorf("%s: paused %v damaged %v told %v; want a stop", name, g.Paused(), g.Damaged(), told)
		}
	}
}

// TestUnreadableFileIsPaused: a pause.json that cannot be read is a stop.
func TestUnreadableFileIsPaused(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, FileName), 0o700); err != nil { // a directory cannot be read as a file
		t.Fatal(err)
	}
	if g := Open(dir, nil, nil); !g.Paused() {
		t.Fatal("an unreadable pause.json did not stop scanning")
	}
}

// TestLocalStopSurvivesRestart: POST /pause stops first, then writes; a new
// start reads the stop before anything else.
func TestLocalStopSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	var order []string
	g := Open(dir, nil, nil)
	g.write = func(p string, b []byte) error {
		order = append(order, "write")
		return os.WriteFile(p, b, 0o600)
	}
	if err := g.PauseLocal(func() { order = append(order, "stop") }); err != nil {
		t.Fatal(err)
	}
	if len(order) != 2 || order[0] != "stop" || order[1] != "write" {
		t.Fatalf("order %v, want stop then write", order)
	}
	g2 := Open(dir, nil, nil)
	if !g2.Paused() || !g2.LocalPaused() {
		t.Fatal("the local stop was lost on restart")
	}
	if err := g2.ResumeLocal(); err != nil {
		t.Fatal(err)
	}
	if g3 := Open(dir, nil, nil); g3.Paused() {
		t.Fatal("the resume was lost on restart")
	}
}

// TestPauseWriteFailureStillStops: a failed write on POST /pause leaves the
// collector stopped and says so.
func TestPauseWriteFailureStillStops(t *testing.T) {
	g := Open(t.TempDir(), nil, nil)
	g.write = func(string, []byte) error { return errors.New("disk full") }
	stopped := false
	err := g.PauseLocal(func() { stopped = true })
	if !errors.Is(err, ErrNotSaved) || !stopped || !g.Paused() {
		t.Fatalf("err %v stopped %v paused %v; want ErrNotSaved and a stop", err, stopped, g.Paused())
	}
}

// TestResumeWriteFailureStaysPaused: POST /resume writes first; if that fails
// the collector stays paused.
func TestResumeWriteFailureStaysPaused(t *testing.T) {
	dir := t.TempDir()
	g := Open(dir, nil, nil)
	if err := g.PauseLocal(nil); err != nil {
		t.Fatal(err)
	}
	g.write = func(string, []byte) error { return errors.New("read-only") }
	if err := g.ResumeLocal(); err == nil || !g.Paused() {
		t.Fatalf("err %v paused %v; want an error and still paused", err, g.Paused())
	}
	if g2 := Open(dir, nil, nil); !g2.Paused() {
		t.Fatal("the stop on disk was lost")
	}
}

// TestPortalStopAndNumbers: a portal stop is obeyed, written and kept across a
// restart; a resume needs the next number; a local stop holds alone.
func TestPortalStopAndNumbers(t *testing.T) {
	dir := t.TempDir()
	var told []bool
	g := Open(dir, nil, func(p bool) { told = append(told, p) })
	if _, err := g.Apply(submit.ScanState{Paused: true, Number: 5}); err != nil {
		t.Fatal(err)
	}
	if !g.PortalPaused() || !told[len(told)-1] {
		t.Fatal("a portal stop was not obeyed")
	}
	g2 := Open(dir, nil, nil)
	if !g2.Paused() {
		t.Fatal("the portal stop was lost on restart")
	}
	if k, _ := g2.Known(); k != 5 {
		t.Fatalf("known %d, want 5", k)
	}
	if _, err := g2.Apply(submit.ScanState{Paused: false, Number: 5}); err != nil || !g2.Paused() {
		t.Fatal("a resume with the same number ended the stop")
	}
	if _, err := g2.Apply(submit.ScanState{Paused: false, Number: 6}); err != nil || g2.Paused() {
		t.Fatal("a resume with the next number did not end the stop")
	}
	if err := g2.PauseLocal(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := g2.Apply(submit.ScanState{Paused: false, Number: 7}); err != nil || !g2.Paused() {
		t.Fatal("a portal answer ended the local stop")
	}
}

// TestSearchNeedsFreshAnswer (S7): no search starts without a valid answer, an
// answer older than fresh is not enough, and a failed ask (a 503) stops it.
func TestSearchNeedsFreshAnswer(t *testing.T) {
	now, at := clockAt(time.Date(2027, 1, 1, 8, 0, 0, 0, time.UTC))
	g := Open(t.TempDir(), now, nil)
	if g.MaySearch(4 * time.Second) {
		t.Fatal("a search may start before any answer")
	}
	g.NoAnswer()
	if g.MaySearch(4 * time.Second) {
		t.Fatal("a search may start after a failed ask")
	}
	if _, err := g.Apply(submit.ScanState{Number: 1}); err != nil {
		t.Fatal(err)
	}
	if !g.MaySearch(4 * time.Second) {
		t.Fatal("a fresh valid answer did not let the search start")
	}
	*at = at.Add(5 * time.Second)
	if g.MaySearch(4 * time.Second) {
		t.Fatal("a stale answer let the search go on")
	}
	if _, err := g.Apply(submit.ScanState{Number: 1}); err != nil || !g.MaySearch(4*time.Second) {
		t.Fatal("a new valid answer did not let the search go on")
	}
	g.NoAnswer()
	if g.MaySearch(4 * time.Second) {
		t.Fatal("a 503 after a valid answer did not stop the search")
	}
	if _, err := g.Apply(submit.ScanState{Paused: true, Number: 2}); err != nil || g.MaySearch(4*time.Second) {
		t.Fatal("a portal stop let the search go on")
	}
}

// TestSearchContinue: a continue is given once, only for a valid next number,
// and never for a first answer.
func TestSearchContinue(t *testing.T) {
	g := Open(t.TempDir(), nil, nil)
	if c, _ := g.Apply(submit.ScanState{SearchContinue: 3}); c || g.TakeSearchContinue() {
		t.Fatal("a first search_continue let a search go on")
	}
	if c, _ := g.Apply(submit.ScanState{SearchContinue: 3}); c {
		t.Fatal("the same number gave a continue")
	}
	if c, _ := g.Apply(submit.ScanState{SearchContinue: 2000}); c {
		t.Fatal("a number far above gave a continue")
	}
	if c, _ := g.Apply(submit.ScanState{SearchContinue: 4}); !c || !g.TakeSearchContinue() || g.TakeSearchContinue() {
		t.Fatal("the next number did not give exactly one continue")
	}
}

// TestPauseFileLinkOrHugeIsAStop: pause.json that is a link, or larger
// than MaxFile, is damaged, so the collector stays paused until a person
// resumes it.
func TestPauseFileLinkOrHugeIsAStop(t *testing.T) {
	for name, prep := range map[string]func(t *testing.T, dir string){
		"link": func(t *testing.T, dir string) {
			other := filepath.Join(t.TempDir(), "elsewhere.json")
			if err := os.WriteFile(other, []byte(`{"version":1}`), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(other, filepath.Join(dir, FileName)); err != nil {
				t.Skipf("no links here: %v", err)
			}
		},
		"huge": func(t *testing.T, dir string) {
			// Valid JSON, only too long: the size alone must refuse it.
			body := append([]byte(`{"version":1}`), bytes.Repeat([]byte(" "), MaxFile)...)
			if err := os.WriteFile(filepath.Join(dir, FileName), body, 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			prep(t, dir)
			g := Open(dir, nil, nil)
			if !g.Damaged() || !g.Paused() {
				t.Fatalf("damaged %v paused %v, want both", g.Damaged(), g.Paused())
			}
		})
	}
}

// TestSharedStateDirIsRefused: a state directory other users could change is
// not used: the gate is paused, says why, and never writes pause.json there.
func TestSharedStateDirIsRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the access list is set by the installer on Windows")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil { //nolint:gosec // the case under test
		t.Fatal(err)
	}
	g := Open(dir, nil, nil)
	if g.DirRefused() == nil || !g.Paused() {
		t.Fatalf("refused %v paused %v, want refused and paused", g.DirRefused(), g.Paused())
	}
	if err := g.ResumeLocal(); err != nil {
		t.Fatal(err)
	}
	if err := g.PauseLocal(func() {}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, FileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pause.json written into the refused directory: %v", err)
	}
}
