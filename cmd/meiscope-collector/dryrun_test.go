package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/adapter"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

func dryRunObservation() submit.Observation {
	return submit.Observation{
		Target:      submit.Target{Kind: submit.KindCTLog, Host: "127.0.0.1"},
		Method:      "ct",
		ObservedAt:  time.Date(2026, 10, 24, 0, 0, 0, 0, time.UTC),
		ServedChain: [][]byte{{0x30, 0x82, 0x01, 0x0a}},
		CTEntry:     &submit.CTEntry{Source: submit.CTSourceCertSpotter, LogID: []byte{1, 2, 3}},
	}
}

// keyedObservations is one batch per place PEM private-key armour can
// hide: a string field, and the two []byte fields that JSON base64-encodes
// (SENT-1). The armour is assembled at run time so that the source holds
// no key-shaped literal for secret scanners to flag.
func keyedObservations() map[string][]submit.Observation {
	armour := "-----BEGIN " + "PRIVATE" + " KEY-----"
	path, chain, logID := dryRunObservation(), dryRunObservation(), dryRunObservation()
	path.Target.Path = armour
	chain.ServedChain = [][]byte{[]byte(armour)}
	logID.CTEntry.LogID = []byte(armour)
	return map[string][]submit.Observation{
		"string field":  {dryRunObservation(), path},
		"ServedChain":   {dryRunObservation(), chain},
		"CTEntry.LogID": {dryRunObservation(), logID},
	}
}

// wantBatch is what each dry-run path wrote before it went through the
// guard: the batch, JSON-encoded with the path's indent.
func wantBatch(t *testing.T, obs []submit.Observation, indent string) []byte {
	t.Helper()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", indent)
	if err := enc.Encode(submit.ObservationBatch{Observations: obs}); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// TestAdapterDryRunPassesThePrivateKeyGuard: adapter run without a core
// (SENT-3). A result with private-key material is refused when the adapter
// hands it over, none of it is kept, and nothing of it is printed; a clean
// result is printed exactly as before.
func TestAdapterDryRunPassesThePrivateKeyGuard(t *testing.T) {
	for name, bad := range keyedObservations() {
		sink := &stdoutSink{}
		if err := sink.Enqueue(context.Background(), bad); !errors.Is(err, submit.ErrPrivateKeyMaterial) {
			t.Fatalf("%s: Enqueue err %v", name, err)
		}
		if len(sink.obs) != 0 {
			t.Fatalf("%s: %d refused observations kept for printing", name, len(sink.obs))
		}
		var out bytes.Buffer
		if err := writeDryRun(context.Background(), &out, inMode(privacy.Full()), bad, "  ", quietLog()); !errors.Is(err, submit.ErrPrivateKeyMaterial) || out.Len() != 0 {
			t.Fatalf("%s: err %v, wrote %d bytes", name, err, out.Len())
		}
	}
	clean := []submit.Observation{dryRunObservation(), dryRunObservation()}
	sink := &stdoutSink{}
	if err := sink.Enqueue(context.Background(), clean); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := adapterCycle(context.Background(), adapter.Env{Log: quietLog()}, nil, nil, inMode(privacy.Full()), nil, nil, nil, &out, quietLog()); err != nil || out.Len() != 0 {
		t.Fatalf("empty cycle: err %v, wrote %q", err, out.String())
	}
	if err := writeDryRun(context.Background(), &out, inMode(privacy.Full()), sink.obs, "  ", quietLog()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), wantBatch(t, clean, "  ")) {
		t.Fatalf("clean batch changed:\n%s", out.String())
	}
}

// TestCTDryRunPassesThePrivateKeyGuard: ct-poll without a core (SENT-3),
// to stdout and to --out. A refused batch writes nothing, creates no file
// and leaves an earlier file as it was.
func TestCTDryRunPassesThePrivateKeyGuard(t *testing.T) {
	dir := t.TempDir()
	for name, bad := range keyedObservations() {
		var out bytes.Buffer
		if err := ctDryRun(context.Background(), inMode(privacy.Full()), bad, "", &out, quietLog()); !errors.Is(err, submit.ErrPrivateKeyMaterial) || out.Len() != 0 {
			t.Fatalf("%s: stdout: err %v, wrote %d bytes", name, err, out.Len())
		}
		fresh := filepath.Join(dir, "fresh.json")
		if err := ctDryRun(context.Background(), inMode(privacy.Full()), bad, fresh, io.Discard, quietLog()); !errors.Is(err, submit.ErrPrivateKeyMaterial) {
			t.Fatalf("%s: --out: err %v", name, err)
		}
		if _, err := os.Stat(fresh); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: --out file was created (%v)", name, err)
		}
		earlier := filepath.Join(dir, "earlier.json")
		if err := os.WriteFile(earlier, []byte("earlier"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := ctDryRun(context.Background(), inMode(privacy.Full()), bad, earlier, io.Discard, quietLog()); !errors.Is(err, submit.ErrPrivateKeyMaterial) {
			t.Fatalf("%s: --out over a file: err %v", name, err)
		}
		if b, err := os.ReadFile(filepath.Clean(earlier)); err != nil || string(b) != "earlier" {
			t.Fatalf("%s: earlier file is now %q, %v", name, b, err)
		}
	}
	clean := []submit.Observation{dryRunObservation()}
	var out bytes.Buffer
	if err := ctDryRun(context.Background(), inMode(privacy.Full()), clean, "", &out, quietLog()); err != nil || !bytes.Equal(out.Bytes(), wantBatch(t, clean, "  ")) {
		t.Fatalf("stdout: err %v\n%s", err, out.String())
	}
	file := filepath.Join(dir, "batch.json")
	if err := ctDryRun(context.Background(), inMode(privacy.Full()), clean, file, io.Discard, quietLog()); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Clean(file)); err != nil || !bytes.Equal(b, wantBatch(t, clean, "  ")) {
		t.Fatalf("--out: err %v\n%s", err, b)
	}
	// No observations still writes a batch, as before.
	out.Reset()
	if err := ctDryRun(context.Background(), inMode(privacy.Full()), nil, "", &out, quietLog()); err != nil || !bytes.Equal(out.Bytes(), wantBatch(t, nil, "  ")) {
		t.Fatalf("empty: err %v\n%s", err, out.String())
	}
}

// TestProbeDryRunPassesThePrivateKeyGuard: the probe schedule without a
// core (SENT-3) refuses a keyed batch and writes nothing; a clean batch is
// one line of JSON, as before.
func TestProbeDryRunPassesThePrivateKeyGuard(t *testing.T) {
	f := newProbeFixture(t)
	var out bytes.Buffer
	s, err := newProbeSchedule(f.env(nil), inMode(privacy.Full()), nil, &out, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	for name, bad := range keyedObservations() {
		if err := s.submit(context.Background(), bad); !errors.Is(err, submit.ErrPrivateKeyMaterial) || out.Len() != 0 {
			t.Fatalf("%s: err %v, wrote %d bytes", name, err, out.Len())
		}
	}
	clean := []submit.Observation{dryRunObservation()}
	if err := s.submit(context.Background(), clean); err != nil || !bytes.Equal(out.Bytes(), wantBatch(t, clean, "")) {
		t.Fatalf("err %v\n%s", err, out.String())
	}
}
