// Package privacy decides in which form observations leave the collector:
// as they are, or with keyed hashes in place of host names, addresses, paths
// and store names (metadata-only mode).
//
// Apply brings observations into the form of the mode. Check looks at the
// finished ones once more, right before they are sent, and accepts exactly
// what Apply makes. In metadata-only mode a value is hashed (package
// hostmask), or it fits a fixed list or pattern that cannot hold a name, or
// it is left out. The lists are those of the core, which refuses a whole
// observation for one value that does not fit.
//
// The certificates themselves are sent unchanged: names in them stay
// readable.
package privacy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/uvamai/meiscope-collector/internal/submit"
)

// ErrNoPolicy is returned by the zero Policy.
var ErrNoPolicy = errors.New("privacy: no mode is set")

type mode int

const (
	unset mode = iota
	full
	metadataOnly
)

// Policy is one of the two modes. The zero value is none of them, and every
// use of it is an error.
type Policy struct {
	mode  mode
	key   func() []byte // as in Key
	epoch string
}

// ClearEpoch is the epoch of Full: names are readable in what has it.
const ClearEpoch = "full"

// Full returns the mode that sends observations as they are.
func Full() Policy { return Policy{mode: full, epoch: ClearEpoch} }

// hashedEpoch begins the epoch of MetadataOnly; the ID of the key follows.
const hashedEpoch = "h1:"

// MetadataOnly returns the mode that sends hashes made with k.
func MetadataOnly(k Key) (Policy, error) {
	if !k.Valid() {
		return Policy{}, ErrNoKey
	}
	return Policy{mode: metadataOnly, key: k.bytes, epoch: hashedEpoch + k.ID()}, nil
}

// Valid reports whether the policy is one of the modes.
func (p Policy) Valid() bool { return p.mode == full || p.mode == metadataOnly }

// Epoch names the mode and the key. Observations of different epochs cannot
// be compared by host. It is empty for the zero Policy.
func (p Policy) Epoch() string { return p.epoch }

// Hashed reports whether host names are hashed (metadata-only mode). The zero
// Policy is not hashed; a caller that must fail closed checks Valid too.
func (p Policy) Hashed() bool { return p.mode == metadataOnly }

// KeyID is the ID of the key that names are hashed with, or empty.
func (p Policy) KeyID() string {
	id, _ := strings.CutPrefix(p.epoch, hashedEpoch)
	if p.mode != metadataOnly {
		return ""
	}
	return id
}

// Reason says why an observation was dropped.
type Reason string

// The reasons. The list is fixed: they are counted and reported by name.
const (
	BadHost    Reason = "bad_host"    // the host or SNI is no name or address, or it is hashed and other values are not
	BadPath    Reason = "bad_path"    // the path is missing, too long or not printable
	BadStore   Reason = "bad_store"   // the store locator is missing, too long or not printable
	LongStore  Reason = "long_store"  // the store locator is too long once it is hashed
	TooLarge   Reason = "too_large"   // the observation waited in the buffer and is too large for it once it is hashed
	BadLeaf    Reason = "bad_leaf"    // the first certificate is not one DER sequence
	NotAllowed Reason = "not_allowed" // the mode has no form for this kind of observation or for a value it needs
)

// Reasons returns all reasons in a fixed order.
func Reasons() []Reason {
	return []Reason{BadHost, BadPath, BadStore, LongStore, TooLarge, BadLeaf, NotAllowed}
}

// Counts says what Apply took away: names of reasons and fields with numbers,
// never a value. The zero value is empty.
type Counts struct {
	// Dropped counts observations.
	Dropped map[Reason]int
	// LeftOut counts values that did not fit, by field. Subject, issuer and
	// common name are left out always and not counted. "served_chain" counts
	// chains that were cut.
	LeftOut map[string]int
}

func (c *Counts) drop(r Reason) {
	if c.Dropped == nil {
		c.Dropped = map[Reason]int{}
	}
	c.Dropped[r]++
}

func (c *Counts) leaveOut(field string) {
	if c.LeftOut == nil {
		c.LeftOut = map[string]int{}
	}
	c.LeftOut[field]++
}

// Add adds the numbers of d to c.
func (c *Counts) Add(d Counts) {
	for r, n := range d.Dropped {
		if c.Dropped == nil {
			c.Dropped = map[Reason]int{}
		}
		c.Dropped[r] += n
	}
	for f, n := range d.LeftOut {
		if c.LeftOut == nil {
			c.LeftOut = map[string]int{}
		}
		c.LeftOut[f] += n
	}
}

// Empty reports whether nothing was taken away.
func (c Counts) Empty() bool { return len(c.Dropped) == 0 && len(c.LeftOut) == 0 }

// The messages of Log.
const (
	DroppedMessage = "metadata-only mode: observations were dropped, because they have no form without names; they are not sent later either"
	LeftOutMessage = "metadata-only mode: values that have no form without names were left out"
)

// droppedTotals is what Log was called with since the start of the process.
var droppedTotals = func() map[Reason]*atomic.Int64 {
	m := map[Reason]*atomic.Int64{}
	for _, r := range Reasons() {
		m[r] = &atomic.Int64{}
	}
	return m
}()

// DroppedTotals returns how many observations this process has dropped since it
// started, for each reason, those with none included.
func DroppedTotals() map[Reason]int64 {
	m := map[Reason]int64{}
	for r, n := range droppedTotals {
		m[r] = n.Load()
	}
	return m
}

// Log writes what was taken away from the collected observations, if anything:
// a warning when some were dropped, because nothing reads them again. It also
// adds them to DroppedTotals, so it is called once for each loss, when that is
// final.
func (c Counts) Log(ctx context.Context, log *slog.Logger, collected int) {
	for r, n := range c.Dropped {
		if t := droppedTotals[r]; t != nil {
			t.Add(int64(n))
		}
	}
	switch {
	case len(c.Dropped) > 0:
		log.WarnContext(ctx, DroppedMessage, "observations", collected, "not_sent", c)
	case len(c.LeftOut) > 0:
		log.InfoContext(ctx, LeftOutMessage, "observations", collected, "not_sent", c)
	}
}

// LogValue implements slog.LogValuer: one group with the numbers.
func (c Counts) LogValue() slog.Value {
	var a []slog.Attr
	for _, r := range slices.Sorted(maps.Keys(c.Dropped)) {
		a = append(a, slog.Int("dropped."+string(r), c.Dropped[r]))
	}
	for _, f := range slices.Sorted(maps.Keys(c.LeftOut)) {
		a = append(a, slog.Int("left_out."+f, c.LeftOut[f]))
	}
	return slog.GroupValue(a...)
}

// Apply returns obs in the form of the mode, in the same order, without the
// observations that have none; dropped counts those. It never fails because
// of an observation. The result shares no memory with obs. Applying a policy
// to its own result changes nothing.
func (p Policy) Apply(obs []submit.Observation) (out []submit.Observation, dropped Counts, err error) {
	if !p.Valid() {
		return nil, Counts{}, ErrNoPolicy
	}
	out = make([]submit.Observation, 0, len(obs))
	for i := range obs {
		o := clone(&obs[i])
		if p.mode == metadataOnly {
			var one Counts
			if r := p.mask(&o, &one); r != "" {
				dropped.drop(r) // and not what was left out of it
				continue
			}
			dropped.Add(one)
		}
		out = append(out, o)
	}
	return out, dropped, nil
}

// Check returns a FormError for the first observation that is not in the form
// of the mode. It cannot see which key a hash was made with.
func (p Policy) Check(obs []submit.Observation) error {
	if !p.Valid() {
		return ErrNoPolicy
	}
	if p.mode == full {
		return nil
	}
	for i := range obs {
		if f, _ := fault(&obs[i]); f != "" {
			return &FormError{Index: i, Field: f}
		}
	}
	return nil
}

// FormError names a field that is not in the form of metadata-only mode. It
// never holds the value.
type FormError struct {
	Index int
	Field string
}

func (e *FormError) Error() string {
	return fmt.Sprintf("privacy: observation %d: %s is not in the form of metadata-only mode; nothing was sent", e.Index, e.Field)
}

// clone returns a copy of o that shares no memory with it.
func clone(o *submit.Observation) submit.Observation {
	c := *o
	c.ServedChain = slices.Clone(o.ServedChain)
	for i := range c.ServedChain {
		c.ServedChain[i] = slices.Clone(c.ServedChain[i])
	}
	if c.TLS = ptr(o.TLS); c.TLS != nil {
		c.TLS.OCSPStapled = ptr(o.TLS.OCSPStapled)
	}
	if c.CTEntry = ptr(o.CTEntry); c.CTEntry != nil {
		c.CTEntry.LogID = slices.Clone(o.CTEntry.LogID)
		c.CTEntry.EntryIndex = ptr(o.CTEntry.EntryIndex)
		c.CTEntry.Timestamp = ptr(o.CTEntry.Timestamp)
	}
	if c.Adapter = ptr(o.Adapter); c.Adapter != nil {
		a := c.Adapter
		if a.Certificate = ptr(a.Certificate); a.Certificate != nil {
			m := a.Certificate
			m.NotBefore, m.NotAfter, m.CA, m.SelfSigned = ptr(m.NotBefore), ptr(m.NotAfter), ptr(m.CA), ptr(m.SelfSigned)
		}
		if a.File = ptr(a.File); a.File != nil {
			a.File.Size, a.File.MTime = ptr(a.File.Size), ptr(a.File.MTime)
		}
		if a.Custody = ptr(a.Custody); a.Custody != nil {
			a.Custody.KeyExportable = ptr(a.Custody.KeyExportable)
		}
		a.Findings = slices.Clone(a.Findings)
		for i := range a.Findings {
			a.Findings[i].NotAfter = ptr(a.Findings[i].NotAfter)
		}
		a.Bindings = slices.Clone(a.Bindings)
	}
	return c
}

func ptr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// String names the epoch.
func (p Policy) String() string {
	if !p.Valid() {
		return "no mode"
	}
	return p.epoch
}
