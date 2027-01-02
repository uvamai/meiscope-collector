package runner

import (
	"cmp"
	"errors"
	"maps"
	"slices"

	"github.com/uvamai/meiscope-collector/internal/health"
	"github.com/uvamai/meiscope-collector/pkg/probe"
)

// maxNamedScopes bounds the scopes whose refused name targets the runner
// remembers: as many as the health report can count (scans.accepted).
const maxNamedScopes = 10000

// namedRefusals are the name targets of one scope version that the
// collector's own settings refused in the last full run, by position.
type namedRefusals struct {
	version int64
	byPos   map[int]string
}

// refusalWord names the collector's own setting behind a probe refusal in the
// words of the health report, or "" when err is not such a refusal. The order
// is the probe's: the always-refused block, then the deny line, then the
// internal allow line.
func refusalWord(err error) string {
	switch {
	case errors.Is(err, probe.ErrForbiddenTarget):
		return health.ReasonAlwaysRefused
	case errors.Is(err, probe.ErrDenied):
		return health.ReasonDenied
	case errors.Is(err, probe.ErrNotInternalAllowed):
		return health.ReasonNotInAllow
	}
	return ""
}

// keepNamed replaces what the runner remembers for key's scope with the
// refusals of a run that scanned every target. It is kept in memory only: a
// restart forgets it until the next full run (S-R3, R2).
func (r *Runner) keepNamed(key orderKey, named map[int]string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if old, ok := r.named[key.id]; ok && old.version > key.version {
		return // a run of an older version never replaces a newer one
	}
	r.named[key.id] = namedRefusals{version: key.version, byPos: maps.Clone(named)}
	if i := slices.Index(r.namedSeq, key.id); i >= 0 {
		r.namedSeq = slices.Delete(r.namedSeq, i, i+1)
	}
	r.namedSeq = append(r.namedSeq, key.id)
	for len(r.namedSeq) > maxNamedScopes {
		delete(r.named, r.namedSeq[0])
		r.namedSeq = r.namedSeq[1:]
	}
}

// NamedRefusals returns the name targets of scope id at version that the
// collector's own settings refused in the last full run, by position in
// rising order. It returns nil when no full run of exactly that version is
// known: a position is only valid for its version. No name or address is
// returned.
func (r *Runner) NamedRefusals(id string, version int64) []health.Refused {
	r.mu.Lock()
	defer r.mu.Unlock()
	n, ok := r.named[id]
	if !ok || n.version != version {
		return nil
	}
	out := make([]health.Refused, 0, len(n.byPos))
	for pos, why := range n.byPos {
		out = append(out, health.Refused{Position: pos, Reason: why})
	}
	slices.SortFunc(out, func(a, b health.Refused) int { return cmp.Compare(a.Position, b.Position) })
	return out
}
