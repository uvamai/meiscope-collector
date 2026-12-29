package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"sync"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// The four reading rules of the core's answer about its data mode, and what
// they mean for the collector. The core reports its mode with the header
// Meiscope-Data-Mode on every answer it knows the tenant of; a collector that
// hashes names ignores the value (the core accepts hashes in both modes), a
// collector that sends clear names stops when the core is not "full".

// privacyStopFile is written when a clear-mode collector's observations were
// refused as not masked: the tenant is in metadata-only mode on the core. A
// later run reads it and sends nothing.
const privacyStopFile = "privacy-stop.json"

// coreModeState is what the collector knows of the core's data mode.
type coreModeState int

const (
	coreModeNone coreModeState = iota // no answer yet: nothing is sent
	coreModeFull
	coreModeMetadataOnly
	coreModeUnknown // a value that is present but not known, also empty
	coreModeServerTooOld
)

// status names the state for GET /status and the health report. The zero state
// (no answer yet) is empty, so it is left out.
func (s coreModeState) status() string {
	switch s {
	case coreModeFull:
		return submit.DataModeFull
	case coreModeMetadataOnly:
		return submit.DataModeMetadataOnly
	case coreModeUnknown:
		return submit.DataModeUnknown
	case coreModeServerTooOld:
		return "server_too_old"
	default:
		return ""
	}
}

// The messages of the four reading rules, one constant each. They are logged
// when the state changes, and are the errors with which a submission that the
// core's answer does not allow is refused.
const (
	modeMetadataOnlyMessage  = "this tenant is in metadata-only mode. Run privacy init on this collector. Nothing is sent."
	modeCheckedMessage       = "Meiscope is being checked. The collector goes on working and keeps its results on this server for up to 72 hours. You do not need to do anything."
	modeServerTooOldMessage  = "This Meiscope server is too old to report its data mode. Nothing is sent. Update the Meiscope server first."
	modeHashesRefusedMessage = "The core refused correctly hashed names. Do not turn hashing off. Contact Meiscope."

	// modeCheckedNoBufferMessage is the "being checked" text where no buffer is
	// open: the observations of this run are not kept, and the collector offers
	// them again on its next cycle.
	modeCheckedNoBufferMessage = "Meiscope is being checked. The collector goes on working. The results of this run are not kept; the collector offers them again on its next cycle."
)

// The refusal errors of the gate. The zero Policy is refused by its own Check,
// so these are only for the core's answer.
var (
	errModeMetadataOnly     = plain(modeMetadataOnlyMessage)
	errModeChecked          = plain(modeCheckedMessage)
	errModeCheckedNoBuffer  = plain(modeCheckedNoBufferMessage)
	errServerTooOld         = plain(modeServerTooOldMessage)
	// errModeNotRead is the refusal before the core has answered with the
	// header at all.
	errModeNotRead = plain("nothing is sent: the core has not said which data mode it is in")
)

// classifyDataModeAnswer turns the core's answer into a state. known is false
// for an answer that says nothing about the mode: one without the header whose
// status is not a success (a network error, a 429, a 5xx, an answer without a
// known tenant). The collector keeps its previous state and asks again with
// back-off. A header that is present counts with every status; a value that is
// present but not known, also an empty one, is unknown, never missing.
func classifyDataModeAnswer(a submit.DataModeAnswer) (state coreModeState, known bool) {
	if a.Present {
		switch a.Value {
		case submit.DataModeFull:
			return coreModeFull, true
		case submit.DataModeMetadataOnly:
			return coreModeMetadataOnly, true
		default:
			return coreModeUnknown, true
		}
	}
	if a.Status >= 200 && a.Status < 300 {
		return coreModeServerTooOld, true
	}
	return coreModeNone, false
}

// dataMode is the one place that reads the core's answer about its data mode
// and turns it into what the collector may do. It sends the collector's own
// mode, reads the core's answer on every call, and is the gate of every submit
// client, so that nothing is sent in a form or at a time the mode does not
// allow. It also holds the refused hashed records the core turned away wrongly
// and offers them again.
type dataMode struct {
	clk clock.Clock
	log *slog.Logger
	own modeSource // the collector's own mode and its form checks

	// stopPath is the privacy-stop.json of this collector; empty in tests that
	// do not write it.
	stopPath string

	// bufferOpen reports whether observations are kept in a buffer while the
	// core is being checked: only then is the 72-hours message true. It is set
	// once, before the first cycle, and only read afterwards.
	bufferOpen bool

	mu             sync.Mutex
	state          coreModeState
	ended          bool // a clear-mode host_not_masked: nothing is sent any more
	collectStopped bool // clear mode: metadata_only seen; only full starts collecting again
	hashesRefused  bool // the fault of the core was logged once
	notMasked      []submit.Observation
}

// newDataMode returns the dataMode of a collector whose own mode is own. read
// says whether the core's answer is read at all (the enrolled service and the
// one-off commands); without it the collector sends in its own mode alone.
// stopPath is where a clear-mode stop is written, or "".
func newDataMode(own modeSource, clk clock.Clock, log *slog.Logger, read bool, stopPath string) *dataMode {
	d := &dataMode{clk: clk, log: log, own: own, stopPath: stopPath}
	if !read {
		d.state = coreModeFull // no answer is read: the core's mode does not gate
	}
	return d
}

// loadStop reads an earlier clear-mode stop, so that a later run sends nothing.
// A collector that hashes ignores the stop and removes the file: the core
// accepts hashes in both modes. A stop file that cannot be read is a stop, not
// "no file": fail closed.
func (d *dataMode) loadStop() {
	if d.stopPath == "" {
		return
	}
	if d.hashing() {
		d.removeStop()
		return
	}
	_, err := os.Stat(d.stopPath)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return
	case err != nil:
		d.log.Warn("the stop file cannot be read; nothing is sent until a genuine full answer from the core removes it", "error", err)
	}
	d.mu.Lock()
	d.ended = true
	d.collectStopped = true
	d.mu.Unlock()
	d.log.Warn(modeMetadataOnlyMessage)
}

// header is the collector's own mode for submit.WithDataMode: empty until the
// mode is known, with which nothing is sent.
func (d *dataMode) header() string {
	p := d.own()
	if !p.Valid() {
		return ""
	}
	if p.KeyID() != "" {
		return submit.DataModeMetadataOnly
	}
	return submit.DataModeFull
}

// hashing reports whether the collector's own mode hashes names. It reads the
// mode, so it must not be called while the dataMode's own lock is held: the
// mode's lock is a different one, and status takes them in the other order.
func (d *dataMode) hashing() bool {
	p := d.own()
	return p.Valid() && p.KeyID() != ""
}

// note reads the core's answer (submit.WithDataModeAnswer). An answer that
// says nothing about the mode keeps the previous state. A genuine full answer
// — a "full" header on a successful answer — removes the stop a host_not_masked
// left and resumes collecting; a "full" header on an error status, or no
// header, does not (a header alone is not proof, and a forged answer must not
// lift the stop).
func (d *dataMode) note(a submit.DataModeAnswer) {
	state, known := classifyDataModeAnswer(a)
	if !known {
		return
	}
	hashing := d.hashing()
	clearStop := false
	d.mu.Lock()
	changed := state != d.state
	d.state = state
	if !hashing {
		switch state { //nolint:exhaustive // only these two states change collecting
		case coreModeMetadataOnly:
			d.collectStopped = true
		case coreModeFull:
			d.collectStopped = false
			if d.ended && a.Status >= 200 && a.Status < 300 {
				d.ended = false
				clearStop = true
			}
		}
	}
	d.mu.Unlock()
	if clearStop {
		d.removeStop()
	}
	if changed {
		d.logState(state, hashing)
	}
}

// logState logs the message of a state that changed behaviour.
func (d *dataMode) logState(s coreModeState, hashing bool) {
	switch s { //nolint:exhaustive // only some states have a message
	case coreModeMetadataOnly:
		if !hashing {
			d.log.Warn(modeMetadataOnlyMessage)
		}
	case coreModeUnknown:
		if !hashing {
			if d.bufferOpen {
				d.log.Warn(modeCheckedMessage)
			} else {
				d.log.Warn(modeCheckedNoBufferMessage)
			}
		}
	case coreModeServerTooOld:
		d.log.Error(modeServerTooOldMessage)
	}
}

// Check implements submit.Gate: the observations must be in the form of the
// collector's own mode, and sending must be allowed now.
func (d *dataMode) Check(obs []submit.Observation) error {
	if err := d.own.Check(obs); err != nil {
		return err
	}
	return d.sendRefusal()
}

// sendRefusal is why nothing may be sent now, or nil.
func (d *dataMode) sendRefusal() error {
	p := d.own()
	if !p.Valid() {
		return privacy.ErrNoPolicy
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ended {
		return errModeMetadataOnly
	}
	hashing := p.KeyID() != ""
	switch d.state {
	case coreModeFull:
		return nil
	case coreModeMetadataOnly:
		if hashing {
			return nil
		}
		return errModeMetadataOnly
	case coreModeUnknown:
		if hashing {
			return nil
		}
		if d.bufferOpen {
			return errModeChecked
		}
		return errModeCheckedNoBuffer
	case coreModeServerTooOld:
		return errServerTooOld
	default:
		return errModeNotRead
	}
}

// collectingAllowed reports whether probing, polling and adapters may run now.
// Only a clear-mode collector that saw metadata_only stops collecting; every
// other answer leaves collecting on, only sending is gated.
func (d *dataMode) collectingAllowed() bool {
	hashing := d.hashing()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ended {
		return false
	}
	if hashing {
		return true
	}
	return !d.collectStopped
}

// held returns the hashed records the core turned away wrongly, to be offered
// again, and empties the side stream.
func (d *dataMode) held() []submit.Observation {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := d.notMasked
	d.notMasked = nil
	return out
}

// noteResult acts on the core's rejections: a clear-mode host_not_masked ends
// sending and writes the stop file; a hashing one is a fault of the core and
// the refused records are held to be offered again.
func (d *dataMode) noteResult(obs []submit.Observation, res submit.Result) {
	notMasked := false
	for _, r := range res.Rejected {
		if r.HostNotMasked() {
			notMasked = true
			break
		}
	}
	if !notMasked {
		return
	}
	hashing := d.hashing()
	d.mu.Lock()
	if !hashing {
		if !d.ended {
			d.ended = true
			d.collectStopped = true
			d.mu.Unlock()
			d.writeStop()
			d.log.Warn(modeMetadataOnlyMessage)
			return
		}
		d.mu.Unlock()
		return
	}
	if !d.hashesRefused {
		d.hashesRefused = true
		d.mu.Unlock()
		d.log.Warn(modeHashesRefusedMessage)
	} else {
		d.mu.Unlock()
	}
	// The refused records move to their own side stream and are offered again.
	var held []submit.Observation
	for _, r := range res.Rejected {
		if r.HostNotMasked() && r.Index >= 0 && r.Index < len(obs) {
			held = append(held, obs[r.Index])
		}
	}
	d.mu.Lock()
	d.notMasked = append(d.notMasked, held...)
	d.mu.Unlock()
}

// writeStop writes the clear-mode stop file once.
func (d *dataMode) writeStop() {
	if d.stopPath == "" {
		return
	}
	if err := os.WriteFile(d.stopPath, []byte("{}\n"), 0o600); err != nil { //nolint:gosec // a marker, not a credential
		d.log.Warn("the stop file could not be written", "error", err)
	}
}

// removeStop removes the clear-mode stop file.
func (d *dataMode) removeStop() {
	if d.stopPath == "" {
		return
	}
	if err := os.Remove(d.stopPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		d.log.Warn("the stop file could not be removed", "error", err)
	}
}

// apply returns obs in the form of the collector's own mode.
func (d *dataMode) apply(ctx context.Context, obs []submit.Observation, log *slog.Logger) ([]submit.Observation, func(), error) {
	return d.own.apply(ctx, obs, log)
}

// policy is the collector's own mode.
func (d *dataMode) policy() privacy.Policy { return d.own() }

// status is the core's mode for GET /status.
func (d *dataMode) status() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.state.status()
}

// isEnded reports whether a clear-mode host_not_masked ended sending.
func (d *dataMode) isEnded() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.ended
}

// stopFilePath is where a collector keeps its clear-mode stop.
func stopFilePath(getenv func(string) string) string {
	return filepath.Join(stateDir(getenv), privacyStopFile)
}
