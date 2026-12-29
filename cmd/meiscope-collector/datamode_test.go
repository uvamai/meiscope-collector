package main

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// TestClassifyDataModeAnswer fixes the four reading rules of the header.
func TestClassifyDataModeAnswer(t *testing.T) {
	for name, c := range map[string]struct {
		a     submit.DataModeAnswer
		state coreModeState
		known bool
	}{
		"full":           {submit.DataModeAnswer{Status: 200, Value: "full", Present: true}, coreModeFull, true},
		"metadata_only":  {submit.DataModeAnswer{Status: 200, Value: "metadata_only", Present: true}, coreModeMetadataOnly, true},
		"unknown":        {submit.DataModeAnswer{Status: 503, Value: "unknown", Present: true}, coreModeUnknown, true},
		"empty counts":   {submit.DataModeAnswer{Status: 200, Value: "", Present: true}, coreModeUnknown, true},
		"unrecognised":   {submit.DataModeAnswer{Status: 200, Value: "zz", Present: true}, coreModeUnknown, true},
		"missing on 200": {submit.DataModeAnswer{Status: 200, Present: false}, coreModeServerTooOld, true},
		"missing on 503": {submit.DataModeAnswer{Status: 503, Present: false}, coreModeNone, false},
		"missing on 429": {submit.DataModeAnswer{Status: 429, Present: false}, coreModeNone, false},
		"missing on 401": {submit.DataModeAnswer{Status: 401, Present: false}, coreModeNone, false},
	} {
		if state, known := classifyDataModeAnswer(c.a); state != c.state || known != c.known {
			t.Errorf("%s: got %v, %v; want %v, %v", name, state, known, c.state, c.known)
		}
	}
}

// dmFor is a dataMode whose own mode is p and whose log goes to buf.
func dmFor(p privacy.Policy, buf *bytes.Buffer) *dataMode {
	log := slog.New(slog.NewTextHandler(buf, nil))
	return newDataMode(inMode(p), clock.NewFake(time.Now()), log, true, "")
}

// noteState moves a dataMode to state, as the core's answer would.
func noteState(d *dataMode, state coreModeState) {
	switch state { //nolint:exhaustive // the test sets the states it needs
	case coreModeFull:
		d.note(submit.DataModeAnswer{Status: 200, Value: "full", Present: true})
	case coreModeMetadataOnly:
		d.note(submit.DataModeAnswer{Status: 200, Value: "metadata_only", Present: true})
	case coreModeUnknown:
		d.note(submit.DataModeAnswer{Status: 200, Value: "unknown", Present: true})
	case coreModeServerTooOld:
		d.note(submit.DataModeAnswer{Status: 200, Present: false})
	}
}

// TestDataModeGatesSending: a clear collector sends only on full, a hashing one
// on full, metadata_only and unknown, and none of them before an answer or on a
// too-old core.
func TestDataModeGatesSending(t *testing.T) {
	for name, c := range map[string]struct {
		p     privacy.Policy
		state coreModeState
		sends bool
	}{
		"clear none":            {privacy.Full(), coreModeNone, false},
		"clear full":            {privacy.Full(), coreModeFull, true},
		"clear metadata_only":   {privacy.Full(), coreModeMetadataOnly, false},
		"clear unknown":         {privacy.Full(), coreModeUnknown, false},
		"clear server_too_old":  {privacy.Full(), coreModeServerTooOld, false},
		"hashed none":           {hashingPolicy(t), coreModeNone, false},
		"hashed full":           {hashingPolicy(t), coreModeFull, true},
		"hashed metadata_only":  {hashingPolicy(t), coreModeMetadataOnly, true},
		"hashed unknown":        {hashingPolicy(t), coreModeUnknown, true},
		"hashed server_too_old": {hashingPolicy(t), coreModeServerTooOld, false},
	} {
		d := dmFor(c.p, &bytes.Buffer{})
		noteState(d, c.state)
		err := d.sendRefusal()
		if c.sends && err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
		if !c.sends && err == nil {
			t.Errorf("%s: not refused", name)
		}
	}
}

// TestHeaderIsEmptyBeforeTheModeIsKnown: no Meiscope-Data-Mode header is sent
// until the collector's own mode is known.
func TestHeaderIsEmptyBeforeTheModeIsKnown(t *testing.T) {
	d := dmFor(privacy.Policy{}, &bytes.Buffer{})
	if h := d.header(); h != "" {
		t.Fatalf("header %q before the mode is known", h)
	}
}

// TestDataModeCollectingStopsAndResumes: a clear collector that saw
// metadata_only stops collecting and only full starts it again, also through an
// unknown answer in between.
func TestDataModeCollectingStopsAndResumes(t *testing.T) {
	d := dmFor(privacy.Full(), &bytes.Buffer{})
	if !d.collectingAllowed() {
		t.Fatal("collects before an answer")
	}
	d.note(submit.DataModeAnswer{Status: 200, Value: "full", Present: true})
	if !d.collectingAllowed() {
		t.Fatal("collects on full")
	}
	d.note(submit.DataModeAnswer{Status: 200, Value: "metadata_only", Present: true})
	if d.collectingAllowed() {
		t.Fatal("a clear collector does not collect on metadata_only")
	}
	d.note(submit.DataModeAnswer{Status: 200, Value: "unknown", Present: true})
	if d.collectingAllowed() {
		t.Fatal("collecting stays stopped on unknown after metadata_only")
	}
	d.note(submit.DataModeAnswer{Status: 200, Value: "full", Present: true})
	if !d.collectingAllowed() {
		t.Fatal("full starts collecting again")
	}

	// A hashing collector always collects.
	h := dmFor(hashingPolicy(t), &bytes.Buffer{})
	h.note(submit.DataModeAnswer{Status: 200, Value: "metadata_only", Present: true})
	if !h.collectingAllowed() {
		t.Fatal("a hashing collector collects whatever the core reports")
	}
}

// TestDataModeLogsTheMessages: each state that changes behaviour logs its exact
// text, once.
func TestDataModeLogsTheMessages(t *testing.T) {
	for name, c := range map[string]struct {
		p          privacy.Policy
		note       submit.DataModeAnswer
		text       string
		bufferOpen bool
	}{
		"metadata_only":    {privacy.Full(), submit.DataModeAnswer{Status: 200, Value: "metadata_only", Present: true}, modeMetadataOnlyMessage, false},
		"unknown":          {privacy.Full(), submit.DataModeAnswer{Status: 200, Value: "unknown", Present: true}, modeCheckedNoBufferMessage, false},
		"unknown buffered": {privacy.Full(), submit.DataModeAnswer{Status: 200, Value: "unknown", Present: true}, modeCheckedMessage, true},
		"server_too_old":   {privacy.Full(), submit.DataModeAnswer{Status: 200, Present: false}, modeServerTooOldMessage, false},
	} {
		var buf bytes.Buffer
		d := dmFor(c.p, &buf)
		d.bufferOpen = c.bufferOpen
		d.note(submit.DataModeAnswer{Status: 200, Value: "full", Present: true})
		buf.Reset()
		d.note(c.note)
		if s := buf.String(); strings.Count(s, c.text) != 1 {
			t.Errorf("%s: %q in the log: %v\n%s", name, c.text, strings.Contains(s, c.text), s)
		}
	}

	// A hashing collector logs none of the clear-mode texts.
	var buf bytes.Buffer
	d := dmFor(hashingPolicy(t), &buf)
	d.note(submit.DataModeAnswer{Status: 200, Value: "metadata_only", Present: true})
	d.note(submit.DataModeAnswer{Status: 200, Value: "unknown", Present: true})
	if s := buf.String(); strings.Contains(s, modeMetadataOnlyMessage) || strings.Contains(s, modeCheckedMessage) || strings.Contains(s, modeCheckedNoBufferMessage) {
		t.Errorf("a hashing collector logs the clear-mode texts:\n%s", s)
	}
}

// TestDataModeClearStop: a clear-mode host_not_masked ends sending and writes
// the stop file; a hashing one is a fault of the core and holds the refused
// records to be offered again.
func TestDataModeClearStop(t *testing.T) {
	obs := markedObservations()
	refused := submit.Result{Rejected: []submit.Rejection{{Index: 0, Code: "invalid_target", Message: "host_not_masked: the host is clear"}}}

	dir := t.TempDir()
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	d := newDataMode(inMode(privacy.Full()), clock.NewFake(time.Now()), log, true, filepath.Join(dir, privacyStopFile))
	d.note(submit.DataModeAnswer{Status: 200, Value: "full", Present: true})
	d.noteResult(obs, refused)
	if !d.isEnded() || d.collectingAllowed() || d.sendRefusal() == nil {
		t.Fatal("a clear-mode host_not_masked did not end sending")
	}
	if _, err := os.Stat(filepath.Join(dir, privacyStopFile)); err != nil {
		t.Fatalf("the stop file was not written: %v", err)
	}
	if !strings.Contains(buf.String(), modeMetadataOnlyMessage) {
		t.Errorf("the message is not logged:\n%s", buf.String())
	}

	// A later run that has already learned the core is full still reads the stop
	// file and sends nothing until a genuine full answer removes it.
	buf.Reset()
	d2 := newDataMode(inMode(privacy.Full()), clock.NewFake(time.Now()), log, true, filepath.Join(dir, privacyStopFile))
	d2.note(submit.DataModeAnswer{Status: 200, Value: "full", Present: true})
	d2.loadStop()
	if err := d2.sendRefusal(); err == nil || err.Error() != modeMetadataOnlyMessage {
		t.Fatalf("a later run after a stop does not refuse: %v", err)
	}

	// A hashing collector holds the refused records and logs the fault.
	hb := &bytes.Buffer{}
	h := newDataMode(inMode(hashingPolicy(t)), clock.NewFake(time.Now()), slog.New(slog.NewTextHandler(hb, nil)), true, "")
	h.note(submit.DataModeAnswer{Status: 200, Value: "metadata_only", Present: true})
	h.noteResult(obs, refused)
	if !strings.Contains(hb.String(), modeHashesRefusedMessage) {
		t.Errorf("the fault is not logged:\n%s", hb.String())
	}
	if held := h.held(); len(held) != 1 {
		t.Fatalf("the refused record was not held: %d", len(held))
	}
	if strings.Contains(hb.String(), "disable") {
		t.Errorf("the fault mentions disable:\n%s", hb.String())
	}
}

// TestDataModeStopFileIsIgnoredAndRemovedWhenHashing: a hashing collector with
// a stop file an earlier clear run left ignores it and removes it, so it is not
// blocked for good.
func TestDataModeStopFileIsIgnoredAndRemovedWhenHashing(t *testing.T) {
	dir := t.TempDir()
	stop := filepath.Join(dir, privacyStopFile)
	if err := os.WriteFile(stop, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	d := newDataMode(inMode(hashingPolicy(t)), clock.NewFake(time.Now()), slog.New(slog.NewTextHandler(&buf, nil)), true, stop)
	d.note(submit.DataModeAnswer{Status: 200, Value: "metadata_only", Present: true})
	d.loadStop()
	if d.isEnded() || !d.collectingAllowed() || d.sendRefusal() != nil {
		t.Fatal("a hashing collector is ended by a clear-mode stop")
	}
	if _, err := os.Stat(stop); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the stop file was not removed: %v", err)
	}
}

// TestDataModeGenuineFullAnswerRemovesTheStop: a genuine full answer (a full
// header on a success) removes the stop and resumes collecting; a full header on
// an error status does not.
func TestDataModeGenuineFullAnswerRemovesTheStop(t *testing.T) {
	obs := markedObservations()
	refused := submit.Result{Rejected: []submit.Rejection{{Index: 0, Code: "invalid_target", Message: "host_not_masked: the host is clear"}}}
	dir := t.TempDir()
	stop := filepath.Join(dir, privacyStopFile)
	d := newDataMode(inMode(privacy.Full()), clock.NewFake(time.Now()), slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)), true, stop)
	d.note(submit.DataModeAnswer{Status: 200, Value: "full", Present: true})
	d.noteResult(obs, refused)
	if !d.isEnded() {
		t.Fatal("the stop was not set")
	}
	// A "full" header on an error status is not a genuine full answer.
	d.note(submit.DataModeAnswer{Status: http.StatusServiceUnavailable, Value: "full", Present: true})
	if !d.isEnded() {
		t.Fatal("a full header on an error lifted the stop")
	}
	// A genuine full answer removes it and resumes collecting.
	d.note(submit.DataModeAnswer{Status: 200, Value: "full", Present: true})
	if d.isEnded() || !d.collectingAllowed() || d.sendRefusal() != nil {
		t.Fatal("a genuine full answer did not remove the stop")
	}
	if _, err := os.Stat(stop); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the stop file was not removed: %v", err)
	}
}
