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

// submitMode is what every way of sending observations needs: the form of the
// mode, and what to do with the core's answer and its rejections.
type submitMode interface {
	policy() privacy.Policy
	apply(ctx context.Context, obs []submit.Observation, log *slog.Logger) (out []submit.Observation, lost func(), err error)
	Check(obs []submit.Observation) error
	// held returns the observations a previous answer refused wrongly, to be
	// offered again; the zero mode holds none.
	held() []submit.Observation
	// noteResult acts on the core's rejections.
	noteResult(obs []submit.Observation, res submit.Result)
	// collectingAllowed reports whether reading the sources is allowed now. A
	// command without a core answer always collects; the dataMode stops a
	// clear collector on metadata_only.
	collectingAllowed() bool
}

// policy is the mode itself.
func (m modeSource) policy() privacy.Policy { return m() }

// held: a command without a core answer holds nothing.
func (m modeSource) held() []submit.Observation { return nil }

// noteResult: a command without a core answer does nothing with rejections.
func (m modeSource) noteResult([]submit.Observation, submit.Result) {}

// collectingAllowed: a command without a core answer always collects; the form
// of the observations is checked by apply, which refuses a missing mode.
func (m modeSource) collectingAllowed() bool { return true }

// apply returns obs in the form of the mode. Everything that sends observations
// calls it first; Check then finds what did not go through it. What the mode does
// not let out is counted in the log and for GET /status, never named, when the
// caller calls lost: once obs will not be read and offered again.
func (m modeSource) apply(ctx context.Context, obs []submit.Observation, log *slog.Logger) (out []submit.Observation, lost func(), err error) {
	out, counts, err := m().Apply(obs)
	if err != nil {
		return nil, nil, err
	}
	if len(obs) == 0 {
		return obs, func() {}, nil // a dry run writes nil and an empty batch differently
	}
	return out, func() { counts.Log(ctx, log, len(obs)) }, nil
}
