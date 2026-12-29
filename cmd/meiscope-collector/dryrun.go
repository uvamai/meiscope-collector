package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"

	"github.com/uvamai/meiscope-collector/internal/submit"
)

// writeDryRun writes obs to w as one observation batch, for the commands
// that print observations when no core is configured (adapter run, ct-poll
// and the probe schedule). It is the only way those commands write
// observations out: in the form of the mode, as they would be sent, and checked
// again as they are written. It applies the same private-key guard as a real
// submission (submit.CheckObservations): standard output is commonly
// redirected to a file or kept in a journal, so a private key must not
// reach it either. Nothing is written when the guard refuses. indent is
// the JSON indent ("" for one line).
func writeDryRun(ctx context.Context, w io.Writer, mode submitMode, obs []submit.Observation, indent string, log *slog.Logger) error {
	obs, err := dryRunForm(ctx, mode, obs, log)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", indent)
	return enc.Encode(submit.ObservationBatch{Observations: obs})
}

// dryRunForm returns obs as writeDryRun writes them, or why they may not be
// written.
func dryRunForm(ctx context.Context, mode submitMode, obs []submit.Observation, log *slog.Logger) ([]submit.Observation, error) {
	if err := submit.CheckObservations(obs); err != nil {
		return nil, err
	}
	obs, lost, err := mode.apply(ctx, obs, log)
	if err != nil {
		return nil, err
	}
	lost()
	return obs, mode.Check(obs)
}
