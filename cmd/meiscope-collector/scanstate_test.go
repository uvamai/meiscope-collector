package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/scanstate"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

func gateSchedule(t *testing.T, dir string) *probeSchedule {
	t.Helper()
	s := newSchedule(func() ([]scope.Signed, error) { return nil, nil }, nil, nil, quietLog(), nil, nil, false)
	s.keepStops(dir)
	return s
}

func postLocal(t *testing.T, h http.Handler, path string) int {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, localReq(http.MethodPost, path, "127.0.0.1:1", "localhost", ""))
	return w.Code
}

// TestPauseSurvivesRestart: POST /pause is written to pause.json and a new
// start is paused before its first connection; POST /resume is written too.
func TestPauseSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	s := gateSchedule(t, dir)
	h := controlHandler(http.NotFoundHandler(), s.gate, s.run, quietLog())
	if c := postLocal(t, h, "/pause"); c != http.StatusNoContent {
		t.Fatalf("pause: %d", c)
	}
	if _, err := os.Stat(filepath.Join(dir, scanstate.FileName)); err != nil {
		t.Fatalf("pause.json not written: %v", err)
	}
	s2 := gateSchedule(t, dir)
	if !s2.run.Paused() {
		t.Fatal("the stop was lost on restart")
	}
	h2 := controlHandler(http.NotFoundHandler(), s2.gate, s2.run, quietLog())
	if c := postLocal(t, h2, "/resume"); c != http.StatusNoContent || s2.run.Paused() {
		t.Fatalf("resume: %d, paused %v", c, s2.run.Paused())
	}
	if s3 := gateSchedule(t, dir); s3.run.Paused() {
		t.Fatal("the resume was lost on restart")
	}
}

// TestDamagedStopFilePauses: a pause.json that cannot be understood pauses the
// runner before anything runs.
func TestDamagedStopFilePauses(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, scanstate.FileName), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s := gateSchedule(t, dir); !s.run.Paused() {
		t.Fatal("a damaged stop file did not pause probing")
	}
}

// TestPauseNotSaved: when pause.json cannot be written, POST /pause still
// stops and says that the stop was not saved.
func TestPauseNotSaved(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(blocker, "state") // under a file: the write fails
	s := gateSchedule(t, dir)
	h := controlHandler(http.NotFoundHandler(), s.gate, s.run, quietLog())
	if c := postLocal(t, h, "/pause"); c != http.StatusInternalServerError || !s.run.Paused() {
		t.Fatalf("pause: %d, paused %v; want 500 and paused", c, s.run.Paused())
	}
	if c := postLocal(t, h, "/resume"); c != http.StatusInternalServerError || !s.run.Paused() {
		t.Fatalf("resume: %d, paused %v; want 500 and still paused", c, s.run.Paused())
	}
}

// TestPortalStop: a stop set in the portal pauses the runner and is kept
// across a restart; POST /resume does not end it; the next number does.
func TestPortalStop(t *testing.T) {
	dir := t.TempDir()
	s := gateSchedule(t, dir)
	answer := submit.ScanState{Paused: true, Number: 3}
	s.scanState = func(context.Context, uint64, uint64) (submit.ScanState, error) { return answer, nil }
	s.askScanState(context.Background())
	if !s.run.Paused() {
		t.Fatal("a portal stop did not pause probing")
	}
	s2 := gateSchedule(t, dir)
	if !s2.run.Paused() {
		t.Fatal("the portal stop was lost on restart")
	}
	h := controlHandler(http.NotFoundHandler(), s2.gate, s2.run, quietLog())
	if c := postLocal(t, h, "/resume"); c != http.StatusConflict || !s2.run.Paused() {
		t.Fatalf("resume under a portal stop: %d, paused %v; want 409 and paused", c, s2.run.Paused())
	}
	var sent uint64
	s2.scanState = func(_ context.Context, known, _ uint64) (submit.ScanState, error) {
		sent = known
		return submit.ScanState{Paused: false, Number: 4}, nil
	}
	s2.askScanState(context.Background())
	if sent != 3 || s2.run.Paused() {
		t.Fatalf("sent known %d, paused %v; want 3 and resumed", sent, s2.run.Paused())
	}
}

// TestScanState503 (S7): against a core that answers 503 not_in_use the
// collector keeps its state for ordinary scans and no search may run.
func TestScanState503(t *testing.T) {
	s := gateSchedule(t, t.TempDir())
	calls := 0
	s.scanState = func(context.Context, uint64, uint64) (submit.ScanState, error) {
		calls++
		return submit.ScanState{}, &submit.PermanentError{Status: http.StatusServiceUnavailable}
	}
	for range 3 {
		s.askScanState(context.Background())
	}
	if calls != 3 || s.run.Paused() || s.gate.MaySearch(searchFresh) {
		t.Fatalf("calls %d, paused %v, maySearch %v; want 3, false, false", calls, s.run.Paused(), s.gate.MaySearch(searchFresh))
	}
	s.scanState = func(context.Context, uint64, uint64) (submit.ScanState, error) {
		return submit.ScanState{}, errors.New("no connection")
	}
	s.askScanState(context.Background())
	if s.gate.MaySearch(searchFresh) {
		t.Fatal("a search may run without an answer")
	}
}
