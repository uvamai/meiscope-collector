package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/runner"
	"github.com/uvamai/meiscope-collector/internal/scanstate"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// How often an enrolled collector asks GET /scan-state: often while a run is in
// progress, so a stop set in the portal ends it within seconds, and seldom
// when nothing runs. Each ask has its own short timeout and no retries: a
// failed ask is no answer, and the next ask comes soon.
const (
	scanStateBusy    = 4 * time.Second
	scanStateIdle    = time.Minute
	scanStateTimeout = 2 * time.Second
	// searchFresh is how old the last valid answer may be for a search piece to
	// start or go on.
	searchFresh = scanStateBusy + scanStateTimeout
)

// scanStateFunc asks the core once (submit.Client.ScanStateOf).
type scanStateFunc func(ctx context.Context, known, searchKnown uint64) (submit.ScanState, error)

// openGate opens the stop file in dir and lets it pause and resume r. A stop
// read from the file holds before the first connection.
func openGate(dir string, r *runner.Runner, clk clock.Clock, log *slog.Logger) *scanstate.Gate {
	g := scanstate.Open(dir, clk.Now, func(paused bool) {
		if paused {
			r.Pause()
		} else {
			r.Resume()
		}
	})
	if err := g.DirRefused(); err != nil {
		log.Error("the state directory is refused: other users could change it; probing stays paused until POST /resume, and no search runs", "error", err)
	} else if g.Damaged() {
		log.Error("the stop file cannot be read: probing stays paused until POST /resume", "file", scanstate.FileName)
	} else if g.Paused() {
		log.Warn("probing is paused: a stop was saved before the restart", "local", g.LocalPaused(), "portal", g.PortalPaused())
	}
	return g
}

// askScanState asks the core once and applies the answer. A failed ask keeps
// the last state for ordinary scans and stops searches; only a change between
// answering and not answering is logged, so a core that does not keep a scan
// state (503 not_in_use) does not fill the log.
func (s *probeSchedule) askScanState(ctx context.Context) {
	if s.scanState == nil {
		return // not enrolled: no answer, so no search
	}
	known, searchKnown := s.gate.Known()
	actx, cancel := context.WithTimeout(ctx, scanStateTimeout)
	st, err := s.scanState(actx, known, searchKnown)
	cancel()
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		s.gate.NoAnswer()
		if !s.scanStateFailing.Swap(true) {
			s.log.WarnContext(ctx, "the core gave no scan state; ordinary scans keep the last state, no search runs", "error", err)
		}
		return
	}
	if s.scanStateFailing.Swap(false) {
		s.log.InfoContext(ctx, "the core gives a scan state again")
	}
	wasPortal := s.gate.PortalPaused()
	if _, err := s.gate.Apply(st); err != nil {
		s.log.ErrorContext(ctx, "the scan state could not be saved; it holds until a restart", "error", err)
	}
	switch now := s.gate.PortalPaused(); {
	case now && !wasPortal:
		s.log.WarnContext(ctx, "probing stopped in the portal")
	case !now && wasPortal:
		s.log.InfoContext(ctx, "probing resumed in the portal")
	}
}

// scanStateLoop asks the core until ctx ends.
func (s *probeSchedule) scanStateLoop(ctx context.Context) {
	for {
		s.askScanState(ctx)
		every := scanStateIdle
		if s.busy() {
			every = scanStateBusy
		}
		if err := s.clk.Sleep(ctx, every); err != nil {
			return
		}
	}
}

// busy reports whether a run is in progress.
func (s *probeSchedule) busy() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.running) > 0
}

// pauseHandler is POST /pause: stop first, then save, then answer. A stop that
// could not be saved still holds, and the answer says so.
func pauseHandler(g *scanstate.Gate, r *runner.Runner, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		if err := g.PauseLocal(r.Pause); err != nil {
			log.ErrorContext(req.Context(), "probing paused, but the stop could not be saved: it ends at a restart", "error", err)
			http.Error(w, "stopped, but not saved: the stop ends at a restart", http.StatusInternalServerError)
			return
		}
		log.WarnContext(req.Context(), "probing paused")
		w.WriteHeader(http.StatusNoContent)
	}
}

// resumeHandler is POST /resume: save first; only a saved resume ends the
// local stop. A stop set in the portal still holds and the answer says so.
func resumeHandler(g *scanstate.Gate, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		if err := g.ResumeLocal(); err != nil {
			log.ErrorContext(req.Context(), "not resumed: the resume could not be saved", "error", err)
			http.Error(w, "not resumed: the resume could not be saved; probing stays paused", http.StatusInternalServerError)
			return
		}
		if g.PortalPaused() {
			log.WarnContext(req.Context(), "the local stop ended; a stop set in the portal still holds")
			http.Error(w, "the local stop ended; a stop set in the portal still holds", http.StatusConflict)
			return
		}
		log.InfoContext(req.Context(), "probing resumed")
		w.WriteHeader(http.StatusNoContent)
	}
}

// errNotReady is the scan-state ask of a collector that may not call the core
// yet: no answer.
var errNotReady = errors.New("scan state: not asked, the collector is not ready to call the core")
