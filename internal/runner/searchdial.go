package runner

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"syscall"
	"time"

	"github.com/uvamai/meiscope-collector/internal/health"
	"github.com/uvamai/meiscope-collector/internal/submit"
	"github.com/uvamai/meiscope-collector/pkg/probe"
)

// ErrNoSearchDialer is returned by a SearchDialer that was not built by
// (*Runner).SearchDialer: it refuses every probe.
var ErrNoSearchDialer = errors.New("runner: the search probe was not built from the collector's runner")

// SearchDialer is the only probe a range search may use. It makes the same
// pkg/probe connection as ordinary scans: the collector's internal deny list,
// its internal allow list and the always-refused address classes are checked
// after resolution and again at dial time, the probe stops after the
// certificate, and it shares the collector-wide pacer and the pause of the
// runner that built it. Only (*Runner).SearchDialer builds one; the zero value
// refuses every probe.
type SearchDialer struct {
	r       *Runner
	timeout time.Duration
}

// SearchDialer returns the guarded probe for a search, with the connect
// timeout of the search (at most 5 seconds, scope.validateSearchPolicy).
func (r *Runner) SearchDialer(timeout time.Duration) *SearchDialer {
	return &SearchDialer{r: r, timeout: timeout}
}

// Built reports whether d was built by (*Runner).SearchDialer.
func (d *SearchDialer) Built() bool { return d != nil && d.r != nil && d.timeout > 0 }

// Pacer returns the collector-wide pacer the runner shares with ordinary
// scans, or nil for a dialer that was not built by a runner.
func (d *SearchDialer) Pacer() *SharedPacer {
	if !d.Built() {
		return nil
	}
	return d.r.pace
}

// Paused reports whether the runner that built d is paused. A dialer that was
// not built by a runner counts as paused.
func (d *SearchDialer) Paused() bool { return !d.Built() || d.r.Paused() }

// Refusal is the runner's Refusal: why the local settings keep the search
// from contacting a, or "". A dialer that was not built refuses everything,
// as its Probe does.
func (d *SearchDialer) Refusal(a netip.Addr) string {
	if !d.Built() {
		return health.ReasonDenied
	}
	return d.r.Refusal(a)
}

// SearchResult is what one search probe found. Outcome is a submit.Outcome*
// value ("" when nothing was contacted); OwnError is a failure on the
// collector's own side; Refused means a local line or the always-refused
// classes forbade the address, so nothing was sent.
type SearchResult struct {
	Outcome  string
	OwnError bool
	Refused  bool
	Chain    [][]byte
	TLS      *submit.TLSParams
}

// Probe makes at most one connection to addr:port. pace is called with the
// vetted address after every check of the local lines and immediately before
// the dial; its error ends the probe and is returned as it is. A refusal by a
// local line returns Refused, never an error, so the caller can count it. The
// connection is cancelled by a pause of the runner, like an ordinary scan's.
func (d *SearchDialer) Probe(ctx context.Context, addr netip.Addr, port int, pace func(context.Context, netip.Addr) error) (SearchResult, error) {
	if !d.Built() {
		return SearchResult{}, ErrNoSearchDialer
	}
	r := d.r
	if r.Paused() {
		return SearchResult{}, ErrPaused
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	id := r.register(cancel)
	defer r.unregister(id)

	// The probe is pinned to this one address, so a name can never widen it.
	allow, err := probe.NewAllow(nil, []netip.Prefix{netip.PrefixFrom(addr, addr.BitLen())})
	if err != nil {
		return SearchResult{Refused: true}, nil
	}
	var paceErr error
	p := probe.New(probe.Options{
		Resolver:      r.o.Resolver,
		Roots:         r.o.Roots,
		Now:           r.o.Clock.Now,
		Logger:        slog.New(slog.DiscardHandler), // a search logs totals only, never an address
		Allow:         allow,
		Deny:          r.o.Deny,
		InternalAllow: r.o.InternalAllow,
		Pace: func(ctx context.Context, a netip.Addr) error {
			if r.Paused() {
				paceErr = ErrPaused
				return paceErr
			}
			paceErr = pace(ctx, a)
			return paceErr
		},
	})
	res, err := p.Probe(ctx, probe.Target{Host: addr.String(), Port: port, Timeout: d.timeout})
	if paceErr != nil {
		return SearchResult{}, paceErr
	}
	outcome := probe.Outcome(err)
	if outcome == "" {
		switch {
		case errors.Is(err, probe.ErrDenied), errors.Is(err, probe.ErrForbiddenTarget),
			errors.Is(err, probe.ErrNotInternalAllowed), errors.Is(err, probe.ErrNotAllowed), errors.Is(err, probe.ErrDialGuard):
			return SearchResult{Refused: true}, nil
		case r.Paused():
			return SearchResult{}, ErrPaused
		case ctx.Err() != nil:
			return SearchResult{}, ctx.Err()
		}
		return SearchResult{}, err
	}
	if outcome == probe.OutcomeTimeout && ownError(err) {
		return SearchResult{OwnError: true}, nil
	}
	out := SearchResult{Outcome: ContractOutcome(outcome)}
	if res != nil {
		for _, c := range res.Chain {
			out.Chain = append(out.Chain, c.Raw)
		}
		stapled := res.OCSPStapled
		out.TLS = &submit.TLSParams{
			Protocol: protocolName(res.StartTLS, port), Plugin: PluginName,
			Version: res.TLSVersion, CipherSuite: res.CipherSuite, ALPN: res.ALPN, OCSPStapled: &stapled,
		}
	}
	return out, nil
}

// ownError reports a connect failure on the collector's own side: no route
// from this host, no free socket or local address, or not permitted. These are
// counted apart from "no answer". An unreachable message from a router is not
// the collector's error and stays "no answer".
func ownError(err error) bool {
	for _, e := range []error{syscall.ENETUNREACH, syscall.EADDRNOTAVAIL, syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.EPERM, syscall.EACCES} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}
