package enrol

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"path/filepath"
	"sync"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/retry"
)

// ErrExpired is returned once the collector certificate has expired without
// being renewed: the core will refuse every request, so the collector stops
// calling it until it is enrolled again.
var ErrExpired = errors.New("the collector certificate has expired without renewal: check the clock of this host first; if it was wrong, correct it and restart the collector; if it is right, stop the collector, move the state directory away and enrol again with a new token")

// RenewBackoff is the wait between failed renewals: 30 seconds, doubling,
// at most one hour, each wait jittered (and never past the expiry).
var RenewBackoff = retry.Policy{Base: 30 * time.Second, Max: time.Hour}

// RenewalReserveFile is the name of the reserve file the renewer keeps in the
// state directory, so a renewal can free space on a nearly full disk.
const RenewalReserveFile = "renewal.reserve"

// Renewer renews the collector certificate at Store.RenewAt (two thirds of
// its lifetime): a new key generated on this host, a CSR, POST
// /collector/v1/certificate over mTLS with the current certificate, then
// Store.Replace. Only the CSR leaves the host.
type Renewer struct {
	Store  *identity.Store
	Client *Client // its HTTP client presents Store's certificate
	Clock  clock.Clock
	Log    *slog.Logger
	// ErrorText is the text of an error in Status (default: its own).
	ErrorText func(error) string
	// Backoff is the wait between failures (RenewBackoff when zero).
	Backoff retry.Policy
	// SaveFirst is for a system where a power loss within seconds can take a
	// new file back (fsutil.NamesCanBeLost). A renewed certificate is then saved
	// beside the present one and used UseAfter later: the core ends the old one
	// when the new one is first used, and until then nothing is lost.
	SaveFirst bool
	// Jitter randomises a back-off wait (default: uniform in [d/2, d]).
	Jitter func(time.Duration) time.Duration

	mu          sync.Mutex
	failures    int
	lastErr     error
	lastRenewed time.Time
	expired     bool

	// Only Step uses these: the leftovers of a crash are gone, and the reserve
	// file could not be written.
	tidied, noReserve bool

	// early is set by Run: the last wait was too short to reach the expiry.
	early bool

	saved savedRenewal // only Step and Settle use it
}

func (r *Renewer) policy() retry.Policy {
	if r.Backoff.Base > 0 {
		return r.Backoff
	}
	return RenewBackoff
}

func (r *Renewer) log() *slog.Logger {
	if r.Log != nil {
		return r.Log
	}
	return slog.New(slog.DiscardHandler)
}

func defaultJitter(d time.Duration) time.Duration {
	if d < 2 {
		return d
	}
	return d/2 + rand.N(d/2+1) //nolint:gosec // back-off jitter, not a secret
}

// Step does what is due now and returns how long to wait before the next
// Step: until RenewAt while the certificate is young, the back-off after a
// failed renewal, or ErrExpired once the certificate has expired.
func (r *Renewer) Step(ctx context.Context) (time.Duration, error) {
	r.ensureReserve(ctx)
	if wait, busy := r.followSaved(ctx); busy {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		return r.untilReserve(wait), nil
	}
	now := r.Clock.Now()
	notAfter := r.Store.NotAfter()
	if !now.Before(notAfter) && r.early {
		// Somebody set the clock, or the host stood still. A clock can be wrong
		// for a moment, and an expiry ends the collector for good.
		r.log().WarnContext(ctx, "by the clock of this host the collector certificate ended all at once: check the clock; if it still says so at the next look, the collector stops calling the core",
			"now", now, "not_after", notAfter, "next_look_in", longestWait.String())
		return longestWait, nil
	}
	if !now.Before(notAfter) {
		r.mu.Lock()
		r.expired = true
		r.mu.Unlock()
		r.log().ErrorContext(ctx, "collector certificate expired without renewal; the collector no longer calls the core",
			"collector_id", r.Store.CollectorID(), "not_after", notAfter, "action", ErrExpired)
		return 0, ErrExpired
	}
	r.mu.Lock()
	r.expired = false // the clock was wrong before
	r.mu.Unlock()
	if at := r.Store.RenewAt(); now.Before(at) {
		return r.untilReserve(at.Sub(now)), nil
	}
	err := r.renew(ctx)
	if err == nil && r.SaveFirst {
		wait, _ := r.followSaved(ctx)
		return r.untilReserve(max(wait, time.Second)), nil // never spin
	}
	if err == nil {
		r.mu.Lock()
		r.failures, r.lastErr, r.lastRenewed = 0, nil, now
		r.mu.Unlock()
		r.log().InfoContext(ctx, "collector certificate renewed",
			"collector_id", r.Store.CollectorID(), "not_after", r.Store.NotAfter(), "renew_at", r.Store.RenewAt())
		// Never spin: a core that issues very short certificates is still
		// asked at most once per back-off base.
		return r.untilReserve(max(r.Store.RenewAt().Sub(now), r.policy().Base)), nil
	}
	if cerr := ctx.Err(); cerr != nil {
		return 0, cerr
	}
	r.mu.Lock()
	r.failures++
	n := r.failures
	r.lastErr = err
	r.mu.Unlock()
	jitter := r.Jitter
	if jitter == nil {
		jitter = defaultJitter
	}
	wait := jitter(r.policy().Delay(n - 1))
	if rem := notAfter.Sub(now); wait > rem {
		wait = rem // wake at the expiry to report it
	}
	if errors.Is(err, identity.ErrScopeKeysChanged) {
		// Misconfiguration or an impostor core: the renewal tried to re-pin
		// the scope-signing keys. Fail closed and say so loudly; retrying
		// keeps failing until the core answers with the pinned keys or the
		// collector is enrolled again.
		r.log().ErrorContext(ctx, "collector certificate renewal refused: the core's answer changes the pinned scope-signing keys",
			"collector_id", r.Store.CollectorID(), "attempt", n, "retry_in", wait.String(), "not_after", notAfter, "error", err)
		return wait, nil
	}
	r.log().WarnContext(ctx, "collector certificate renewal failed; retrying",
		"attempt", n, "retry_in", wait.String(), "not_after", notAfter, "error", err)
	return wait, nil
}

// renew makes and stores a new key and certificate.
func (r *Renewer) renew(ctx context.Context) error {
	key, err := identity.NewKey()
	if err != nil {
		return err
	}
	csr, err := identity.CSR(key)
	if err != nil {
		return err
	}
	cred, err := r.Client.Renew(ctx, csr)
	if err != nil {
		return err
	}
	if err := checkRenewedValidity(cred, r.Clock.Now(), r.Store.NotAfter()); err != nil {
		return err
	}
	// The reserve gives a renewal room on a full disk: it is freed before the
	// identity is replaced and written again after, whether that worked or not.
	keep := r.Store.Replace
	if r.SaveFirst {
		keep = r.Store.SaveRenewal
	}
	if err := r.withRoom(ctx, func() error { return keep(key, cred) }); err != nil {
		r.saved = savedRenewal{} // the file may be there all the same: look
		return fmt.Errorf("keep the renewed certificate: %w", err)
	}
	if r.SaveFirst {
		now := r.Clock.Now()
		r.saved = savedRenewal{stage: stageSaved, since: now, leaf: leafOf(cred)}
		r.log().InfoContext(ctx, "renewed collector certificate saved; it is used when it is surely on the disk", "use_in", UseAfter.String())
	}
	return nil
}

// withRoom frees the reserve file, runs do, and writes the file again.
func (r *Renewer) withRoom(ctx context.Context, do func() error) error {
	if err := fsutil.RemoveReserve(fsutil.OS{}, filepath.Join(r.Store.Dir(), RenewalReserveFile)); err != nil {
		r.log().WarnContext(ctx, "renewal: could not remove the reserve file to free space", "error", err)
	}
	err := do()
	r.ensureReserve(ctx)
	return err
}

// ensureReserve writes the renewal reserve file when it is missing or has the
// wrong size. A failure is not a reason to stop: it is logged once, and tried
// again within an hour (untilReserve).
func (r *Renewer) ensureReserve(ctx context.Context) {
	path := filepath.Join(r.Store.Dir(), RenewalReserveFile)
	err := error(nil)
	if !r.tidied {
		err = fsutil.RemoveTemps(fsutil.OS{}, path)
		r.tidied = err == nil
	}
	present, perr := fsutil.ReservePresent(fsutil.OS{}, path)
	if perr == nil && !present {
		perr = fsutil.WriteReserve(fsutil.OS{}, path)
	}
	err = errors.Join(err, perr)
	if err != nil && !r.noReserve {
		r.log().WarnContext(ctx, "renewal: the reserve file, which makes a renewal possible on a full disk, is missing; trying again every hour", "error", err)
	}
	r.noReserve = err != nil
}

// untilReserve shortens a wait while the reserve file is missing: the disk may
// have room long before the next renewal.
func (r *Renewer) untilReserve(wait time.Duration) time.Duration {
	if r.noReserve {
		return min(wait, time.Hour)
	}
	return wait
}

// ErrRenewedValidity refuses a renewed certificate that is not valid now or
// does not outlive the current one; the current certificate stays in use and
// renewal is retried with back-off.
var ErrRenewedValidity = errors.New("the renewed certificate is refused")

// checkRenewedValidity accepts the leaf of cred only when
// NotBefore <= now < NotAfter and its NotAfter is later than current's: a
// renewal must never swap in a certificate that is not yet valid, already
// expired, or shorter-lived than the one it replaces.
func checkRenewedValidity(cred identity.Credentials, now, current time.Time) error {
	b, _ := pem.Decode([]byte(cred.CertificateChain))
	if b == nil || b.Type != "CERTIFICATE" {
		return fmt.Errorf("%w: no certificate in the answer", ErrRenewedValidity)
	}
	leaf, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRenewedValidity, err)
	}
	switch {
	case now.Before(leaf.NotBefore):
		return fmt.Errorf("%w: not valid before %s, now is %s (check this host's clock)", ErrRenewedValidity, leaf.NotBefore.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	case !now.Before(leaf.NotAfter):
		return fmt.Errorf("%w: it expired at %s", ErrRenewedValidity, leaf.NotAfter.UTC().Format(time.RFC3339))
	case !leaf.NotAfter.After(current):
		return fmt.Errorf("%w: it expires at %s, not later than the current certificate (%s)", ErrRenewedValidity, leaf.NotAfter.UTC().Format(time.RFC3339), current.UTC().Format(time.RFC3339))
	}
	return nil
}

// longestWait is the longest wait of Run. A wait counts running time only: a
// longer one would not notice that the clock of the host was corrected or that the
// host stood still.
const longestWait = time.Hour

// Run renews until ctx ends (nil) or the certificate expires (ErrExpired).
func (r *Renewer) Run(ctx context.Context) error {
	for {
		wait, err := r.Step(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		wait = min(wait, longestWait)
		r.early = wait < r.Store.NotAfter().Sub(r.Clock.Now())
		if r.Clock.Sleep(ctx, wait) != nil {
			return nil
		}
	}
}

// RenewalStatus is what the collector's status output shows of renewal.
type RenewalStatus struct {
	LastRenewed time.Time `json:"last_renewed,omitzero"`
	Failures    int       `json:"consecutive_failures"`
	LastError   string    `json:"last_error,omitempty"`
	Expired     bool      `json:"expired"`
}

// Status reports the renewal state.
func (r *Renewer) Status() RenewalStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := RenewalStatus{LastRenewed: r.lastRenewed, Failures: r.failures, Expired: r.expired}
	switch {
	case r.lastErr == nil:
	case r.ErrorText != nil:
		st.LastError = r.ErrorText(r.lastErr)
	default:
		st.LastError = r.lastErr.Error()
	}
	return st
}
