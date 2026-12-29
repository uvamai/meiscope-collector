// Package submit is the collector's client of the core's collector API: POST /collector/v1/observations with gzip-compressed JSON
// batches of at most 1000 observations, GET /collector/v1/owned-domains and
// GET /collector/v1/scopes, all retried with back-off.
package submit

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/redirect"
	"github.com/uvamai/meiscope-collector/internal/retry"
	"github.com/uvamai/meiscope-collector/internal/scope"
)

// Endpoints below the core base URL.
const (
	ObservationsPath  = "/collector/v1/observations"
	OwnedDomainsPath  = "/collector/v1/owned-domains"
	ScopesPath        = "/collector/v1/scopes"
	HealthPath        = "/collector/v1/health"
	maxResponseBytes  = 16 << 20
	maxDiscardedBytes = 1 << 20
)

// MaxWireBytes is the core's limit on the compressed body (10 MiB); batches
// are split before they reach it.
const MaxWireBytes = 10 << 20

// DefaultRetry is the back-off for submissions.
var DefaultRetry = retry.Policy{Attempts: 5, Base: time.Second, Max: time.Minute, MaxRetryAfter: 5 * time.Minute}

// Gate looks at every batch right before it is encoded. An error means that
// the batch is not in the form in which it may leave this host; it is not sent.
type Gate interface {
	Check(obs []Observation) error
}

// HeaderDataMode is the header in which the collector and the core tell each
// other the data mode: the collector sends its own, the core its answer.
const HeaderDataMode = "Meiscope-Data-Mode"

// The values of HeaderDataMode. An empty value with the header present counts
// as DataModeUnknown, never as missing.
const (
	DataModeFull         = "full"
	DataModeMetadataOnly = "metadata_only"
	DataModeUnknown      = "unknown"
)

// DataModeAnswer is what the core answered with the header: the HTTP status,
// the header value, and whether the header was present at all. A present header
// counts with every status; only its absence is judged by the status.
type DataModeAnswer struct {
	Status  int
	Value   string
	Present bool
}

// Client submits observation batches.
type Client struct {
	base      *url.URL
	hc        *http.Client
	gate      Gate
	clk       clock.Clock
	policy    retry.Policy
	batch     int
	maxWire   int
	userAgent string
	log       *slog.Logger

	// sendMode is the collector's own data mode, sent in HeaderDataMode on
	// every request. It returns "" while the mode is not known, and nothing is
	// sent then.
	sendMode func() string
	// modeAnswer is called for every answer, with the header of the core, if
	// any. It is not called for a network error, which has no answer.
	modeAnswer func(DataModeAnswer)

	mu      sync.Mutex
	unknown map[string]bool // unknown rejection codes already logged, at most maxUnknownCodes and otherUnknownCodes
}

// Option configures a Client.
type Option func(*Client)

// WithClock sets the clock (tests).
func WithClock(c clock.Clock) Option { return func(cl *Client) { cl.clk = c } }

// WithRetry sets the back-off policy.
func WithRetry(p retry.Policy) Option { return func(cl *Client) { cl.policy = p } }

// WithBatchSize sets the batch size (1..MaxBatch).
func WithBatchSize(n int) Option {
	return func(cl *Client) {
		if n >= 1 && n <= MaxBatch {
			cl.batch = n
		}
	}
}

// WithLogger sets the logger; each rejection code the collector does not
// know is logged on it once.
func WithLogger(l *slog.Logger) Option { return func(cl *Client) { cl.log = l } }

// WithUserAgent sets the User-Agent header.
func WithUserAgent(ua string) Option { return func(cl *Client) { cl.userAgent = ua } }

// WithDataMode sets the collector's own data mode, sent in HeaderDataMode. An
// empty answer sends no header.
func WithDataMode(mode func() string) Option { return func(cl *Client) { cl.sendMode = mode } }

// WithDataModeAnswer reports the header of every answer of the core, with its
// status. It is not called for a network error.
func WithDataModeAnswer(fn func(DataModeAnswer)) Option {
	return func(cl *Client) { cl.modeAnswer = fn }
}

// New returns a client for the core at base (an absolute URL). hc carries the
// collector's mTLS identity once enrolment exists. gate is asked about every
// batch; there is no client without one.
func New(base string, hc *http.Client, gate Gate, opts ...Option) (*Client, error) {
	if v := reflect.ValueOf(gate); !v.IsValid() || (v.Kind() == reflect.Func || v.Kind() == reflect.Pointer) && v.IsNil() {
		return nil, errors.New("submit: no gate")
	}
	u, err := url.Parse(base)
	if err != nil {
		return nil, errors.New("core URL: cannot be parsed as a URL") // the parse error can quote part of it (P43-2)
	}
	if u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("core URL must be absolute, got %q", platform.RedactURL(base))
	}
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	hc = redirect.Client(hc) // never replay a batch to a URL nobody configured
	c := &Client{
		base: u, hc: hc, gate: gate, clk: clock.System{}, policy: DefaultRetry, batch: MaxBatch, maxWire: MaxWireBytes,
		log: slog.New(slog.DiscardHandler), unknown: map[string]bool{},
	}
	for _, o := range opts {
		o(c)
	}
	return c, nil
}

// Result sums the core's answers over all batches. Rejection indices refer
// to the slice given to Submit.
type Result struct {
	Batches    int
	Accepted   int
	Duplicates int
	Rejected   []Rejection
	// Reasons counts the rejections by Rejection.Reason.
	Reasons map[string]int
}

// Withheld counts the rejections counted as LocalStoreDisabled.
func (r Result) Withheld() int {
	n := 0
	for _, rj := range r.Rejected {
		if rj.Reason == LocalStoreDisabled {
			n++
		}
	}
	return n
}

// PermanentError is a 4xx answer that retrying cannot fix.
type PermanentError struct {
	Status  int
	Problem Problem
}

// HTTPStatus is Status.
func (e *PermanentError) HTTPStatus() int { return e.Status }

func (e *PermanentError) Error() string {
	return fmt.Sprintf("core refused the request: HTTP %d %s %s", e.Status, e.Problem.Title, e.Problem.Detail)
}

// Submit sends obs in batches. It stops at the first batch that fails and
// returns the result so far with the error; batches are idempotent at the
// core, so the caller retries the whole slice next cycle.
func (c *Client) Submit(ctx context.Context, obs []Observation) (Result, error) {
	var res Result
	for start := 0; start < len(obs); start += c.batch {
		end := min(start+c.batch, len(obs))
		if err := c.sendSplit(ctx, obs[start:end], start, &res); err != nil {
			return res, err
		}
	}
	return res, nil
}

// sendSplit sends one batch, halving it while the compressed body exceeds
// the wire limit.
func (c *Client) sendSplit(ctx context.Context, obs []Observation, offset int, res *Result) error {
	body, err := c.encode(obs)
	if err != nil {
		return fmt.Errorf("batch starting at observation %d: %w", offset, err)
	}
	if len(body) > c.maxWire {
		if len(obs) == 1 {
			return fmt.Errorf("observation %d alone exceeds %d bytes compressed", offset, c.maxWire)
		}
		half := len(obs) / 2
		if err := c.sendSplit(ctx, obs[:half], offset, res); err != nil {
			return err
		}
		return c.sendSplit(ctx, obs[half:], offset+half, res)
	}
	br, err := c.post(ctx, body, len(obs), func() error { return c.gate.Check(obs) })
	if err != nil {
		return err
	}
	res.Batches++
	res.Accepted += br.Accepted
	res.Duplicates += br.Duplicates
	for _, r := range br.Rejected {
		switch {
		case r.Withheld(&obs[r.Index]):
			r.Reason = LocalStoreDisabled
		case r.Known():
			r.Reason = r.Code
		default:
			r.Reason = c.unknownReason(r)
		}
		r.Index += offset
		if res.Reasons == nil {
			res.Reasons = map[string]int{}
		}
		res.Reasons[r.Reason]++
		res.Rejected = append(res.Rejected, r)
	}
	return nil
}

// unknownReason is the reason a rejection with a code this collector does not
// know is counted under. It logs each such code once, and one line for all
// codes after the first maxUnknownCodes. The observation is still counted as
// rejected (it is not resent).
func (c *Client) unknownReason(r Rejection) string {
	reason := RejectionReason(r.Code)
	c.mu.Lock()
	seen := c.unknown[reason]
	if !seen && len(c.unknown) >= maxUnknownCodes {
		reason = otherUnknownCodes
		seen = c.unknown[reason]
	}
	c.unknown[reason] = true
	c.mu.Unlock()
	if !seen {
		c.log.Warn("the core rejected an observation with a code this collector does not know; it is counted as rejected and not resent",
			"code", r.Code, "reason", reason, "message", r.Message)
	}
	return reason
}

// encode returns the gzip-compressed JSON batch. It refuses a batch with
// private-key armour in any field (ErrPrivateKeyMaterial): nothing that
// looks like a private key is ever put on the wire.
func (c *Client) encode(obs []Observation) ([]byte, error) {
	if err := c.gate.Check(obs); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(ObservationBatch{Observations: obs})
	if err != nil {
		return nil, fmt.Errorf("encode batch: %w", err)
	}
	// containsPrivateKey(raw) is a fast first pass over the batch's
	// marshalled JSON, which this encoding needs anyway; it catches armour
	// in string fields but not in a []byte/[][]byte field (base64-encoded
	// by the marshal), so the raw scan below is also needed. Either path
	// falls through to CheckObservations to name the offending index.
	rawHit := false
	for i := range obs {
		if containsPrivateKeyRaw(&obs[i]) {
			rawHit = true
			break
		}
	}
	if containsPrivateKey(raw) || rawHit {
		if err := CheckObservations(obs); err != nil {
			return nil, err
		}
		return nil, ErrPrivateKeyMaterial
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(append(raw, '\n')); err != nil {
		return nil, fmt.Errorf("encode batch: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("gzip batch: %w", err)
	}
	return buf.Bytes(), nil
}

// post sends a batch of n observations. recheck is asked again before every
// attempt of the request, retries included, so that a batch the core's answer
// has since forbidden is not sent again; its error ends the call.
func (c *Client) post(ctx context.Context, body []byte, n int, recheck func() error) (ObservationBatchResult, error) {
	var out ObservationBatchResult
	err := c.do(ctx, http.MethodPost, ObservationsPath, body, http.StatusAccepted, answerBase+int64(n)*answerPerObs, recheck, func(b []byte) (err error) {
		out, err = decodeBatchResult(b, n)
		return err
	})
	if err != nil {
		return ObservationBatchResult{}, fmt.Errorf("submit observations: %w", err)
	}
	return out, nil
}

// OwnedDomains returns the tenant's owned domains (GET
// /collector/v1/owned-domains), the domains the CT poller queries.
func (c *Client) OwnedDomains(ctx context.Context) ([]string, error) {
	var out []string
	err := c.do(ctx, http.MethodGet, OwnedDomainsPath, nil, http.StatusOK, maxResponseBytes, nil, func(b []byte) (err error) {
		var a struct {
			Domains json.RawMessage `json:"domains"`
		}
		if err = decodeJSON(b, &a); err == nil {
			out, err = decodeList[string](a.Domains)
		}
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("owned domains: %w", err)
	}
	return out, nil
}

// Health posts the health report body (POST /collector/v1/health) once, without
// retry: a lost report is not resent, the next one comes on schedule. The body
// of the core's answer is not read. A 401 is returned as a PermanentError so
// that the caller stops; every other status and a network error are reported
// and otherwise ignored.
func (c *Client) Health(ctx context.Context, body []byte) error {
	endpoint := c.base.JoinPath(HealthPath).String()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.userAgent != "" {
		req.Header.Set("User-Agent", c.userAgent)
	}
	if c.sendMode != nil {
		if m := c.sendMode(); m != "" {
			req.Header.Set(HeaderDataMode, m)
		}
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	if c.modeAnswer != nil {
		values, present := resp.Header[HeaderDataMode]
		value := ""
		if len(values) > 0 {
			value = values[0]
		}
		c.modeAnswer(DataModeAnswer{Status: resp.StatusCode, Value: value, Present: present})
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDiscardedBytes))
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return &PermanentError{Status: resp.StatusCode, Problem: Problem{Title: http.StatusText(resp.StatusCode), Status: resp.StatusCode}}
	}
	return nil
}

// Scopes returns the signed scan scopes the core lists (GET
// /collector/v1/scopes, schema ScopeList), as received: nothing in them is
// trusted until each is verified with the pinned keys (scope.VerifyKeyring).
func (c *Client) Scopes(ctx context.Context) ([]scope.Signed, error) {
	var out []scope.Signed
	err := c.do(ctx, http.MethodGet, ScopesPath, nil, http.StatusOK, maxResponseBytes, nil, func(b []byte) (err error) {
		var a struct {
			Scopes json.RawMessage `json:"scopes"`
		}
		if err = decodeJSON(b, &a); err == nil {
			out, err = decodeList[scope.Signed](a.Scopes)
		}
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("scopes: %w", err)
	}
	if out == nil {
		return nil, errors.New("scopes: the answer has no scopes list")
	}
	return out, nil
}

// do sends one request, retrying network errors, 429 and 5xx with back-off,
// and gives the body of a want-status answer, at most limit bytes, to decode.
// Any other status is a PermanentError. recheck, when not nil, is asked again
// before every retry (the first send is already gated by the caller's encode);
// its error ends the call, so a gate that the first answer made refuse stops
// the retries.
func (c *Client) do(ctx context.Context, method, path string, body []byte, want int, limit int64, recheck func() error, decode func([]byte) error) error {
	endpoint := c.base.JoinPath(path).String()
	for attempt := 0; ; attempt++ {
		if attempt > 0 && recheck != nil {
			if err := recheck(); err != nil {
				return err
			}
		}
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, endpoint, rd)
		if err != nil {
			return err
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Content-Encoding", "gzip")
		}
		req.Header.Set("Accept", "application/json")
		if c.userAgent != "" {
			req.Header.Set("User-Agent", c.userAgent)
		}
		if c.sendMode != nil {
			if m := c.sendMode(); m != "" {
				req.Header.Set(HeaderDataMode, m)
			}
		}
		resp, err := c.hc.Do(req)
		if err == nil && c.modeAnswer != nil {
			values, present := resp.Header[HeaderDataMode]
			value := ""
			if len(values) > 0 {
				value = values[0]
			}
			c.modeAnswer(DataModeAnswer{Status: resp.StatusCode, Value: value, Present: present})
		}
		var hdr http.Header
		switch {
		case err != nil:
			if ctx.Err() != nil {
				return ctx.Err()
			}
			err = platform.RedactError(err) // never the core URL's user name or query in a log or /status
		case resp.StatusCode == want:
			b, derr := readAnswer(resp.Body, limit)
			_ = resp.Body.Close()
			if derr == nil {
				derr = decode(b)
			}
			if derr != nil {
				return fmt.Errorf("decode answer: %w", derr)
			}
			return nil
		case redirect.Is(resp):
			rerr := redirect.Check(resp)
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDiscardedBytes))
			_ = resp.Body.Close()
			return &PermanentError{Status: resp.StatusCode, Problem: Problem{Title: "Redirect not followed", Status: resp.StatusCode, Detail: rerr.Error()}}
		case retry.Retryable(resp.StatusCode):
			hdr = resp.Header
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDiscardedBytes))
			_ = resp.Body.Close()
			err = fmt.Errorf("HTTP %d", resp.StatusCode)
		default:
			p := readProblem(resp)
			return &PermanentError{Status: resp.StatusCode, Problem: p}
		}
		if attempt >= c.policy.Attempts {
			return fmt.Errorf("giving up after %d attempts: %w", attempt+1, err)
		}
		wait, ok := c.policy.Wait(attempt, hdr, c.clk.Now())
		if !ok {
			return fmt.Errorf("core asked to retry after %s: %w", wait, err)
		}
		if err := c.clk.Sleep(ctx, wait); err != nil {
			return err
		}
	}
}

func readProblem(resp *http.Response) Problem {
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var p Problem
	if err := json.Unmarshal(b, &p); err != nil || p.Title == "" {
		p = Problem{Title: http.StatusText(resp.StatusCode), Status: resp.StatusCode, Detail: strings.TrimSpace(string(b))}
	}
	p.Title, p.Detail = platform.Clip(p.Title, maxMessageText), platform.Clip(p.Detail, maxMessageText)
	return p
}

// IsPermanent reports whether err is a PermanentError.
func IsPermanent(err error) bool {
	var pe *PermanentError
	return errors.As(err, &pe)
}
