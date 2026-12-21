package main

import (
	"encoding/json"
	"io"

	"github.com/uvamai/meiscope-collector/internal/submit"
)

// writeDryRun writes obs to w as one observation batch, for the commands
// that print observations when no core is configured (adapter run, ct-poll
// and the probe schedule). It is the only way those commands write
// observations out, and it applies the same private-key guard as a real
// submission (submit.CheckObservations): standard output is commonly
// redirected to a file or kept in a journal, so a private key must not
// reach it either. Nothing is written when the guard refuses. indent is
// the JSON indent ("" for one line).
func writeDryRun(w io.Writer, obs []submit.Observation, indent string) error {
	if err := submit.CheckObservations(obs); err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", indent)
	return enc.Encode(submit.ObservationBatch{Observations: obs})
}
