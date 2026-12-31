package submit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"

	"github.com/uvamai/meiscope-collector/internal/retry"
)

// MaxStateNumber is the largest StateNumber (schema StateNumber.maximum).
const MaxStateNumber uint64 = 9007199254740991

// maxScanStateBytes bounds the answer: three small fields.
const maxScanStateBytes = 4 << 10

// ScanState is the core's answer to GET /scan-state (schema ScanState).
type ScanState struct {
	Paused         bool   `json:"paused"`
	Number         uint64 `json:"number"`
	SearchContinue uint64 `json:"search_continue"`
}

// ErrScanStateInvalid is an answer to GET /scan-state that is not a valid
// ScanState: a field missing, unknown or of the wrong type, a number out of
// its limits, or more than one JSON value. Such an answer is no answer.
var ErrScanStateInvalid = errors.New("scan state: the answer is not a valid ScanState")

// ScanStateOf asks the core whether this collector may scan (GET
// /collector/v1/scan-state), sending the numbers it knows. It asks once,
// without retries: the caller polls on its own schedule, and every failure,
// a 503 included, is no answer.
func (c *Client) ScanStateOf(ctx context.Context, known, searchKnown uint64) (ScanState, error) {
	if known > MaxStateNumber || searchKnown > MaxStateNumber {
		return ScanState{}, fmt.Errorf("scan state: a known number is above %d", MaxStateNumber)
	}
	q := url.Values{}
	q.Set("known", strconv.FormatUint(known, 10))
	q.Set("search_known", strconv.FormatUint(searchKnown, 10))
	var out ScanState
	err := c.doWith(ctx, retry.Policy{}, http.MethodGet, ScanStatePath+"?"+q.Encode(), nil, http.StatusOK, maxScanStateBytes, nil, func(b []byte) error {
		s, err := decodeScanState(b)
		out = s
		return err
	})
	if err != nil {
		return ScanState{}, fmt.Errorf("scan state: %w", err)
	}
	return out, nil
}

// decodeScanState decodes a ScanState strictly: one JSON object with exactly
// the three fields, each once, no other field, numbers within
// 0..MaxStateNumber, and nothing after the object.
func decodeScanState(b []byte) (ScanState, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return ScanState{}, ErrScanStateInvalid
	}
	raw := map[string]json.RawMessage{}
	for dec.More() {
		t, err := dec.Token()
		key, ok := t.(string)
		if err != nil || !ok {
			return ScanState{}, ErrScanStateInvalid
		}
		if _, seen := raw[key]; seen {
			return ScanState{}, ErrScanStateInvalid // a field given twice
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return ScanState{}, ErrScanStateInvalid
		}
		raw[key] = v
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return ScanState{}, ErrScanStateInvalid
	}
	if _, err := dec.Token(); err == nil || !errors.Is(err, io.EOF) {
		return ScanState{}, ErrScanStateInvalid // more after the object
	}
	if len(raw) != 3 {
		return ScanState{}, ErrScanStateInvalid
	}
	p, ok1 := raw["paused"]
	n, ok2 := raw["number"]
	sc, ok3 := raw["search_continue"]
	if !ok1 || !ok2 || !ok3 {
		return ScanState{}, ErrScanStateInvalid
	}
	var s ScanState
	switch string(p) {
	case "true":
		s.Paused = true
	case "false":
	default:
		return ScanState{}, ErrScanStateInvalid
	}
	var err error
	if s.Number, err = stateNumber(n); err != nil {
		return ScanState{}, err
	}
	if s.SearchContinue, err = stateNumber(sc); err != nil {
		return ScanState{}, err
	}
	return s, nil
}

// stateNumber parses one StateNumber: a plain non-negative integer, no sign,
// fraction or exponent, at most MaxStateNumber.
func stateNumber(b json.RawMessage) (uint64, error) {
	s := string(b)
	if s == "" || len(s) > 16 || (len(s) > 1 && s[0] == '0') {
		return 0, ErrScanStateInvalid
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, ErrScanStateInvalid
		}
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil || v > MaxStateNumber {
		return 0, ErrScanStateInvalid
	}
	return v, nil
}
