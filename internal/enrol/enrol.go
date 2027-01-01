// Package enrol is the collector's client of the core's enrolment surface
// (collector contract 0.10.0): POST /collector/v1/enrol, which redeems a
// one-time token for a client certificate, and POST /collector/v1/certificate,
// which renews it over mTLS. Only a CSR is ever sent; the private key stays
// on the host. The token is a credential: it is never logged or returned in
// an error.
package enrol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/redirect"
)

// Endpoints below the core base URL.
const (
	EnrolPath       = "/collector/v1/enrol"
	CertificatePath = "/collector/v1/certificate"
	maxAnswerBytes  = 1 << 20
	maxProblemBytes = 64 << 10
	maxProblemText  = 1 << 10 // of the title and of the detail, in errors and logs
)

// ErrTokenRefused is the core's 401 on POST /enrol: the token is invalid,
// expired or already used (the reason is only in the customer's audit log).
var ErrTokenRefused = errors.New("the enrolment token is invalid, expired or already used: ask for a new one")

// ErrNameTaken is the core's 409 on POST /enrol: the customer already has a
// collector of the token's name. The token stays unused.
var ErrNameTaken = errors.New("this customer already has a collector of this token's name (the token is still unused)")

// ErrEnrolmentRefused is the core's 403 enrolment_refused (contract 0.10.0):
// the device does not match the approved request. The core gives no detail
// to the installer; the customer's admin sees the reason. The code stays usable.
var ErrEnrolmentRefused = errors.New("the core refused this enrolment: the device does not match the approved request (name, operating system, architecture or package); an admin of this customer can see why in the portal")

// ErrRedirected is any 3xx answer. The collector never follows a redirect,
// so the token is never sent to another address. It is redirect.ErrRefused:
// callers may check either.
var ErrRedirected = redirect.ErrRefused

// Platform is what the collector was built for (contract 0.10.0).
type Platform struct {
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	Package string `json:"package"`
	Version string `json:"version"`
}

// Error is any other refusal by the core, with its problem detail.
type Error struct {
	Status int
	Title  string
	Detail string
}

// HTTPStatus is Status.
func (e *Error) HTTPStatus() int { return e.Status }

func (e *Error) Error() string {
	msg := fmt.Sprintf("core answered HTTP %d", e.Status)
	if e.Title != "" {
		msg += ": " + e.Title
	}
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	return msg
}

// Retryable reports whether the same request may succeed later (503: the
// CA did not issue or enrolment is not configured yet).
func (e *Error) Retryable() bool { return e.Status == http.StatusServiceUnavailable }

// Client calls the core's enrolment endpoints.
type Client struct {
	base      *url.URL
	hc        *http.Client
	userAgent string
}

// New returns a client for the core at base, an absolute https URL. hc must
// trust the core's server certificate; for Renew it must also present the
// collector certificate (identity.Store.Transport).
func New(base string, hc *http.Client, userAgent string) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil {
		return nil, errors.New("core URL: cannot be parsed as a URL") // the parse error can quote part of it (P43-2)
	}
	if u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("core URL must be an absolute https URL, got %q", platform.RedactURL(base))
	}
	if hc == nil {
		return nil, errors.New("enrol: no HTTP client")
	}
	// Never follow a redirect: the token and the CSR go to the configured
	// core only.
	return &Client{base: u, hc: redirect.Client(hc), userAgent: userAgent}, nil
}

// Enrol redeems token with csr (PEM) and returns the issued credentials.
// It does not retry: a token is single use, so a lost answer must not be
// replayed blindly.
func (c *Client) Enrol(ctx context.Context, token, name string, plat Platform, csr string) (identity.Credentials, error) {
	body, err := json.Marshal(struct {
		Token    string   `json:"token"`
		Name     string   `json:"name"`
		Platform Platform `json:"platform"`
		CSR      string   `json:"csr"`
	}{token, name, plat, csr})
	if err != nil {
		return identity.Credentials{}, err
	}
	cred, err := c.post(ctx, EnrolPath, body)
	switch {
	case err == nil:
		return cred, nil
	case isStatus(err, http.StatusUnauthorized):
		return identity.Credentials{}, ErrTokenRefused
	case isStatus(err, http.StatusForbidden):
		return identity.Credentials{}, ErrEnrolmentRefused
	case isStatus(err, http.StatusConflict):
		return identity.Credentials{}, ErrNameTaken
	default:
		return identity.Credentials{}, fmt.Errorf("enrol: %w", err)
	}
}

// Renew asks for a new certificate for csr (PEM). The request is
// authenticated by the collector's current certificate (mTLS).
func (c *Client) Renew(ctx context.Context, csr string) (identity.Credentials, error) {
	body, err := json.Marshal(struct {
		CSR string `json:"csr"`
	}{csr})
	if err != nil {
		return identity.Credentials{}, err
	}
	cred, err := c.post(ctx, CertificatePath, body)
	if err != nil {
		return identity.Credentials{}, fmt.Errorf("renew certificate: %w", err)
	}
	return cred, nil
}

func isStatus(err error, status int) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == status
}

func (c *Client) post(ctx context.Context, path string, body []byte) (identity.Credentials, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base.JoinPath(path).String(), bytes.NewReader(body))
	if err != nil {
		return identity.Credentials{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.userAgent != "" {
		req.Header.Set("User-Agent", c.userAgent)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		// Never the core URL's user name or query in a log or /status.
		return identity.Credentials{}, platform.RedactError(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if err := redirect.Check(resp); err != nil {
		return identity.Credentials{}, err
	}
	if resp.StatusCode != http.StatusCreated {
		return identity.Credentials{}, readError(resp)
	}
	var cred identity.Credentials
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAnswerBytes)).Decode(&cred); err != nil {
		return identity.Credentials{}, fmt.Errorf("decode answer: %w", err)
	}
	return cred, nil
}

// readError turns a non-201 answer into an *Error, keeping the problem
// detail (application/problem+json) when there is one.
func readError(resp *http.Response) *Error {
	e := &Error{Status: resp.StatusCode}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxProblemBytes))
	if strings.Contains(resp.Header.Get("Content-Type"), "json") {
		var p struct {
			Title  string `json:"title"`
			Detail string `json:"detail"`
		}
		if json.Unmarshal(b, &p) == nil {
			e.Title, e.Detail = platform.Clip(p.Title, maxProblemText), platform.Clip(p.Detail, maxProblemText)
		}
	}
	return e
}
