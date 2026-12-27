package main

import (
	"context"
	"log/slog"

	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// modeSource returns the mode that observations are sent in now. In the service
// that is the zero Policy, with which nothing is sent, until the mode was read
// (loadMode). It is the submit.Gate of every client here.
type modeSource func() privacy.Policy

// inMode is the modeSource of a command, whose mode stays as it was at the start.
func inMode(p privacy.Policy) modeSource { return func() privacy.Policy { return p } }

// Check implements submit.Gate.
func (m modeSource) Check(obs []submit.Observation) error { return m().Check(obs) }

// apply returns obs in the form of the mode. Everything that sends observations
// calls it first; Check then finds what did not go through it. What the mode does
// not let out is counted in the log, never named.
func (m modeSource) apply(ctx context.Context, obs []submit.Observation, log *slog.Logger) ([]submit.Observation, error) {
	out, counts, err := m().Apply(obs)
	if err != nil {
		return nil, err
	}
	if len(obs) == 0 {
		return obs, nil // a dry run writes nil and an empty batch differently
	}
	if !counts.Empty() {
		log.InfoContext(ctx, "metadata-only mode: not everything collected has a form without names", "observations", len(obs), "not_sent", counts)
	}
	return out, nil
}
