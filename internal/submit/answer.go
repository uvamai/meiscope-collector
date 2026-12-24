package submit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/uvamai/meiscope-collector/internal/platform"
)

// Limits on what an answer from the core can make the collector read, keep and
// log. For observations they follow from the batch that was sent, never from
// the answer.
const (
	// An answer to n observations is at most answerBase + n*answerPerObs bytes.
	answerBase   = 64 << 10
	answerPerObs = 4 << 10
	// maxListEntries bounds the scopes and the owned domains in one answer.
	maxListEntries = 10_000
	// Longer texts are cut.
	maxCodeText    = 100
	maxMessageText = 1 << 10
	// maxUnknownCodes is how many unknown rejection codes are logged and
	// counted by name; the rest are counted together as otherUnknownCodes.
	maxUnknownCodes   = 20
	otherUnknownCodes = "unknown:(others)"
)

// readAnswer reads a whole answer of at most limit bytes.
func readAnswer(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("the answer is larger than %d bytes", limit)
	}
	return b, nil
}

// decodeJSON decodes the JSON value b starts with.
func decodeJSON(b []byte, out any) error { return json.NewDecoder(bytes.NewReader(b)).Decode(out) }

// eachEntry decodes the JSON array raw one entry at a time and stops with an
// error at the first entry above limit or the first error of f. No array (null
// or absent) has no entries.
func eachEntry[T any](raw json.RawMessage, limit int, f func(T) error) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil {
		return err
	} else if t != json.Delim('[') {
		return errors.New("want a JSON array")
	}
	for n := 0; dec.More(); n++ {
		if n == limit {
			return fmt.Errorf("more than %d entries", limit)
		}
		var v T
		if err := dec.Decode(&v); err != nil {
			return err
		}
		if err := f(v); err != nil {
			return err
		}
	}
	return nil
}

// decodeList decodes the JSON array raw of at most maxListEntries entries. It
// returns nil for no array.
func decodeList[T any](raw json.RawMessage) ([]T, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	out := []T{}
	err := eachEntry(raw, maxListEntries, func(v T) error {
		out = append(out, v)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// decodeBatchResult decodes the answer to a batch of n observations. It
// refuses one that rejects an observation twice or one that was not sent.
func decodeBatchResult(b []byte, n int) (ObservationBatchResult, error) {
	var a struct {
		Accepted   int             `json:"accepted"`
		Duplicates int             `json:"duplicates"`
		Rejected   json.RawMessage `json:"rejected"`
	}
	if err := decodeJSON(b, &a); err != nil {
		return ObservationBatchResult{}, err
	}
	out := ObservationBatchResult{Accepted: a.Accepted, Duplicates: a.Duplicates}
	check := NewIndexCheck(n)
	err := eachEntry(a.Rejected, n, func(r Rejection) error {
		if err := check.Add(r.Index); err != nil {
			return err
		}
		r.Code, r.Message = platform.Clip(r.Code, maxCodeText), platform.Clip(r.Message, maxMessageText)
		out.Rejected = append(out.Rejected, r)
		return nil
	})
	if err != nil {
		return ObservationBatchResult{}, fmt.Errorf("rejected: %w", err)
	}
	return out, nil
}

// IndexCheck verifies that the rejections of one answer name observations of
// the batch, each at most once.
type IndexCheck struct{ seen []bool }

// NewIndexCheck returns a check for a batch of n observations.
func NewIndexCheck(n int) *IndexCheck { return &IndexCheck{seen: make([]bool, n)} }

// Add returns an error when i is outside the batch or was added before.
func (c *IndexCheck) Add(i int) error {
	if i < 0 || i >= len(c.seen) {
		return fmt.Errorf("the core rejected observation %d of a batch of %d", i, len(c.seen))
	}
	if c.seen[i] {
		return fmt.Errorf("the core rejected observation %d of a batch of %d more than once", i, len(c.seen))
	}
	c.seen[i] = true
	return nil
}
