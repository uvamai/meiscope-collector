package runner

import (
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/health"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/submit"
	"github.com/uvamai/meiscope-collector/pkg/probe"
)

// DefaultWorkers is how many targets are probed at once.
const DefaultWorkers = 16

// ErrCanaryFailed is returned when every attempt in a scope's canary batch
// failed outright (refused or timed out) or nothing was attempted at all:
// the run stops before scanning the rest of the target list.
var ErrCanaryFailed = errors.New("runner: canary batch did not pass")

// Options configure a Runner.
type Options struct {
	Clock         clock.Clock          // default clock.System
	Resolver      probe.Resolver       // default net.DefaultResolver
	Roots         *x509.CertPool       // default the system roots
	Logger        *slog.Logger         // default slog.Default()
	Workers       int                  // default DefaultWorkers
	Deny          *probe.Deny          // internal deny list (MEISCOPE_INTERNAL_DENY)
	InternalAllow *probe.InternalAllow // internal allow list (MEISCOPE_INTERNAL_ALLOW)
	// InternalAllowUnreadable reports that MEISCOPE_INTERNAL_ALLOW was set but
	// could not be read. The runner then refuses private addresses and offers no
	// corrected line, because a corrected line would replace the operator's own.
	InternalAllowUnreadable bool
}

// Runner probes the targets of verified scopes. Pause stops every scope's
// attempts at once: no new connection starts and open ones are cancelled.
type Runner struct {
	o      Options
	paused atomic.Bool
	pace   *SharedPacer

	mu      sync.Mutex
	cancels map[int]context.CancelFunc
	nextID  int
	canary  map[string]int64 // scope ID -> version whose canary passed
	// told remembers, per order and version, the refused private addresses for
	// which a corrected allow line has already been offered, so a later scan
	// offers a line only when a new address is refused. toldSeq is the order in
	// which keys were last offered, oldest first: above maxToldKeys the oldest
	// key is dropped. toldAddrSeq is the order in which the addresses of a key
	// were offered, oldest first: above maxToldAddresses the oldest address is
	// dropped.
	told        map[orderKey]map[netip.Addr]struct{}
	toldSeq     []orderKey
	toldAddrSeq map[orderKey][]netip.Addr
	// named holds, per scope id, the name targets the collector's own settings
	// refused in the last full run of that scope (namedRefusals); namedSeq is
	// the order the ids were last written, oldest first, above maxNamedScopes
	// the oldest is dropped.
	named    map[string]namedRefusals
	namedSeq []string
}

// orderKey is one order and version, the key of the told memory.
type orderKey struct {
	id      string
	version int64
}

// maxToldKeys bounds the number of order-and-version keys the runner
// remembers, so a long-lived service that sees many orders does not grow
// without bound.
const maxToldKeys = 256

// maxToldAddresses bounds the number of refused private addresses the runner
// remembers for one order and version, so a name that keeps resolving to new
// addresses does not grow the memory without bound; above it the oldest
// address is dropped. An order with more refused addresses than this writes
// its count line at every scan, because the dropped address is never told:
// that is acceptable, and the bound still keeps the memory fixed.
const maxToldAddresses = 1024

// New returns a Runner.
func New(o Options) *Runner {
	if o.Clock == nil {
		o.Clock = clock.System{}
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Workers < 1 {
		o.Workers = DefaultWorkers
	}
	return &Runner{o: o, pace: NewSharedPacer(o.Clock), cancels: map[int]context.CancelFunc{}, canary: map[string]int64{}, told: map[orderKey]map[netip.Addr]struct{}{}, toldAddrSeq: map[orderKey][]netip.Addr{}, named: map[string]namedRefusals{}}
}

// Pause stops all scanning until Resume: it cancels every run in progress
// (open connections close at once) and refuses new attempts.
func (r *Runner) Pause() {
	r.paused.Store(true)
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.cancels {
		c()
	}
}

// Resume allows scanning again; the schedule starts the next run.
func (r *Runner) Resume() { r.paused.Store(false) }

// Paused reports whether the runner is paused.
func (r *Runner) Paused() bool { return r.paused.Load() }

// SharedPacer returns the collector-wide pacing state this runner shares with
// the search runner and the health check.
func (r *Runner) SharedPacer() *SharedPacer { return r.pace }

// Report summarises one run of a scope.
type Report struct {
	Planned  int
	Denied   int
	Attempts int            // connections made
	Outcomes map[string]int // by contract outcome
	// NotRun counts planned attempts that did not run (pause, window,
	// shutdown or a failed canary); they produce no observation.
	NotRun int
	DryRun bool
}

// Run probes every target of sc once and passes each attempt's observation
// to emit (called from one goroutine at a time). In dry-run mode it plans
// and logs the targets and connects to nothing.
func (r *Runner) Run(ctx context.Context, sc *scope.Scope, emit func(submit.Observation)) (Report, error) {
	jobs, denied := Plan(sc)
	rep := Report{Planned: len(jobs), Denied: len(denied), Outcomes: map[string]int{}, DryRun: sc.Policy.DryRun}
	if len(denied) > 0 {
		r.o.Logger.InfoContext(ctx, "targets on the deny list, not probed", "scope", sc.ID, "count", len(denied))
	}
	// A target listed as an ordinary target on a port searches cannot probe is
	// an override: it is probed because it is listed explicitly, and the run
	// leaves a log entry for it.
	for _, j := range jobs {
		if scope.BlockedSearchPort(j.Target.Port) {
			r.o.Logger.WarnContext(ctx, "target on a port blocked for searches, probed as an ordinary target", "scope", sc.ID, "host", j.Target.Host, "port", j.Target.Port)
		}
	}
	// Collect the distinct private addresses the internal allow list refuses,
	// for the one line the run then logs about them.
	var refusedMu sync.Mutex
	refused := map[netip.Addr]struct{}{}
	addRefused := func(a netip.Addr) {
		refusedMu.Lock()
		defer refusedMu.Unlock()
		refused[a] = struct{}{}
	}
	// finished says whether the run scanned every planned target. A run that
	// stopped early (pause, shutdown, a failed canary) has a partial picture of
	// the refused private addresses, so no corrected line is offered for it.
	finished := false
	defer func() { r.logInternalAllow(ctx, sc, refused, finished) }()
	// The name targets the collector's own settings refused in this run, by
	// position, for the not_allowed part of the health report. Only a run
	// that scanned every target replaces what the last one found.
	var namedMu sync.Mutex
	named := map[int]string{}
	addNamed := func(j Job, err error) {
		why := refusalWord(err)
		if j.IP.IsValid() || why == "" {
			return // an address is judged without a scan (scope.NotContacted)
		}
		namedMu.Lock()
		defer namedMu.Unlock()
		named[j.Pos] = why
	}
	defer func() {
		if finished && !sc.Policy.DryRun {
			r.keepNamed(orderKey{id: sc.ID, version: sc.Version}, named)
		}
	}()
	if sc.Policy.DryRun {
		for _, j := range jobs {
			// A literal address that the deny list, the always-refused block or
			// the internal allow list would refuse is said to be refused, so the
			// dry run is truthful. A name is not resolved here, so it is still
			// said to be probed.
			if j.IP.IsValid() && r.wouldRefuse(j.IP) {
				r.o.Logger.InfoContext(ctx, "dry run: would be refused", "scope", sc.ID, "host", j.Target.Host, "port", j.Target.Port)
				continue
			}
			r.o.Logger.InfoContext(ctx, "dry run: would probe", "scope", sc.ID, "host", j.Target.Host, "port", j.Target.Port, "snis", len(j.SNIs))
		}
		finished = true
		return rep, nil
	}
	if r.paused.Load() {
		rep.NotRun = attempts(jobs)
		return rep, ErrPaused
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	id := r.register(cancel)
	defer r.unregister(id)

	pc := newPacerShared(r.pace, sc.Policy, r.paused.Load, totalRateFor(sc))
	var mu sync.Mutex
	out := func(o submit.Observation) {
		mu.Lock()
		defer mu.Unlock()
		rep.Attempts++
		rep.Outcomes[o.Outcome]++
		emit(o)
	}
	notRun := func(n int) {
		mu.Lock()
		defer mu.Unlock()
		rep.NotRun += n
	}

	rest := jobs
	if !r.canaryPassed(sc) {
		n := int(math.Ceil(float64(len(jobs)) * sc.Policy.CanaryPercent / 100))
		n = min(max(n, 1), len(jobs))
		r.runJobs(ctx, sc, pc, jobs[:n], out, notRun, addRefused, addNamed)
		if ctx.Err() != nil || r.paused.Load() {
			notRun(attempts(jobs[n:]))
			return rep, r.stopReason(ctx)
		}
		// Canary gate: a run obeys the "canary" of its ScanPolicy. At this
		// point rep.Attempts/rep.Outcomes hold only
		// the canary batch's own results, nothing from rest has run yet.
		// "Passed" is deliberately lenient -- any attempt that got an answer
		// at all (cert_seen, reached, even tls_failed) counts, so a canary
		// of a handful of targets isn't derailed by one odd one. A canary
		// with zero attempts (every job skipped by the deny list, the scan
		// window or an allow-list rejection) is treated as passed too, on
		// purpose: those are ordinary scheduling/config outcomes already
		// handled elsewhere (and "rest" is then empty anyway, since it is
		// skipped by the exact same gate), not evidence the network is
		// unreachable. Only a batch that made attempts and got nothing but
		// refusals or timeouts back is indistinguishable from "this scope
		// cannot reach its network", which is exactly the misconfiguration
		// this gate exists to catch before it burns through the whole
		// remaining target list at full scale.
		if rep.Attempts > 0 && rep.Outcomes[submit.OutcomeRefused]+rep.Outcomes[submit.OutcomeTimeout] >= rep.Attempts {
			notRun(attempts(jobs[n:]))
			return rep, ErrCanaryFailed
		}
		r.markCanary(sc)
		rest = jobs[n:]
	}
	r.runJobs(ctx, sc, pc, rest, out, notRun, addRefused, addNamed)
	if ctx.Err() != nil || r.paused.Load() {
		return rep, r.stopReason(ctx)
	}
	finished = true
	return rep, nil
}

// runEnded says that the run was stopped or has reached its deadline. The
// probe sets the deadline of the run on its connection, and that connection's
// timeout can fire a moment before ctx.Err() says so: an attempt that ends
// then was cut off by the deadline, and is not a timeout of the server.
func runEnded(ctx context.Context) bool {
	if ctx.Err() != nil {
		return true
	}
	dl, ok := ctx.Deadline()
	return ok && !time.Now().Before(dl)
}

func (r *Runner) stopReason(ctx context.Context) error {
	if r.paused.Load() {
		return ErrPaused
	}
	return ctx.Err()
}

func (r *Runner) runJobs(ctx context.Context, sc *scope.Scope, pc *pacer, jobs []Job, out func(submit.Observation), notRun func(int), refused func(netip.Addr), named func(Job, error)) {
	ch := make(chan Job)
	var wg sync.WaitGroup
	for range min(r.o.Workers, max(len(jobs), 1)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range ch {
				r.runJob(ctx, sc, pc, j, out, notRun, refused, named)
			}
		}()
	}
	for i, j := range jobs {
		select {
		case ch <- j:
		case <-ctx.Done():
			notRun(attempts(jobs[i:]))
			close(ch)
			wg.Wait()
			return
		}
	}
	close(ch)
	wg.Wait()
}

// runJob makes one attempt per SNI on the job's target, in order. When the
// port is closed or silent (refused, timeout), the remaining names on the
// same target are reported with that outcome without connecting again: the
// port's state is the same for every name.
func (r *Runner) runJob(ctx context.Context, sc *scope.Scope, pc *pacer, j Job, out func(submit.Observation), notRun func(int), refused func(netip.Addr), named func(Job, error)) {
	allow, err := allowFor(j)
	if err != nil || allow == nil {
		// Fail closed: a job whose allow list the runner cannot build is
		// never probed. A nil Allow means "no list" to probe.New, so the
		// probe would run unrestricted; refuse the whole job instead and
		// count every SNI as not run.
		r.o.Logger.WarnContext(ctx, "target not probed: allow list rejected", "scope", sc.ID, "host", j.Target.Host, "port", j.Target.Port, "error", err)
		notRun(len(j.SNIs))
		return
	}
	for i, sni := range j.SNIs {
		if runEnded(ctx) {
			notRun(len(j.SNIs) - i)
			return
		}
		var dialled netip.Addr
		p := probe.New(probe.Options{
			Resolver:      r.o.Resolver,
			Roots:         r.o.Roots,
			Now:           r.o.Clock.Now,
			Logger:        r.o.Logger,
			Allow:         allow,
			Deny:          r.o.Deny,
			InternalAllow: r.o.InternalAllow,
			Pace: func(ctx context.Context, a netip.Addr) error {
				// Only a wait that ended in a dial is fed back to the
				// pacer: a cancelled wait is not a network timeout.
				if err := pc.wait(ctx, a); err != nil {
					return err
				}
				// Book an open connection before the dial, so ordinary
				// scans hold to the per-address and total caps too.
				if err := r.pace.Acquire(ctx, a); err != nil {
					return err
				}
				// The window may have closed, or the run may have been
				// paused, while this target waited for a slot: check again
				// and give the slot back rather than dial late.
				if err := pc.check(); err != nil {
					r.pace.Release(a)
					return err
				}
				dialled = a
				return nil
			},
		})
		at := r.o.Clock.Now().UTC()
		res, err := p.Probe(ctx, probe.Target{
			Host:     j.Target.Host,
			Port:     j.Target.Port,
			SNI:      sni,
			StartTLS: Mode(j.Target.Protocol),
			Timeout:  time.Duration(sc.Policy.ConnectTimeoutSeconds) * time.Second,
		})
		if dialled.IsValid() {
			r.pace.Release(dialled)
		}
		outcome := probe.Outcome(err)
		if err != nil && runEnded(ctx) {
			// The run ended during the attempt: stopped, or at the scope's
			// not_after. What the attempt saw until then is no result.
			notRun(len(j.SNIs) - i)
			return
		}
		if outcome == "" {
			if runEnded(ctx) || errors.Is(err, context.Canceled) || errors.Is(err, ErrPaused) || errors.Is(err, ErrOutsideTime) {
				notRun(len(j.SNIs) - i)
				return
			}
			// A refusal by the internal allow list is the same for every server
			// name on this target, and the run's one summary line about refused
			// private addresses covers it: no per-target line is written for it.
			// The addresses are gathered for that summary.
			if errors.Is(err, probe.ErrNotInternalAllowed) {
				named(j, err)
				var nae *probe.NotInternalAllowedError
				if errors.As(err, &nae) {
					for _, a := range nae.Addrs {
						refused(a)
					}
				}
				notRun(len(j.SNIs) - i)
				return
			}
			// A refusal by the internal deny list or the always-refused block is
			// the same for every server name on this target, so it is reported
			// once for the whole target with a count, never once per name.
			if errors.Is(err, probe.ErrDenied) || errors.Is(err, probe.ErrForbiddenTarget) {
				named(j, err)
				r.o.Logger.WarnContext(ctx, "target not probed", "scope", sc.ID, "host", j.Target.Host, "port", j.Target.Port, "count", len(j.SNIs)-i, "error", err)
				notRun(len(j.SNIs) - i)
				return
			}
			r.o.Logger.WarnContext(ctx, "target not probed", "scope", sc.ID, "host", j.Target.Host, "port", j.Target.Port, "error", err)
			notRun(1)
			continue
		}
		if dialled.IsValid() {
			pc.record(dialled, outcome == probe.OutcomeTimeout)
		}
		o := observation(j, sni, at, outcome, res)
		out(o)
		if outcome == probe.OutcomeRefused || outcome == probe.OutcomeTimeout {
			for _, other := range j.SNIs[i+1:] {
				out(observation(j, other, at, outcome, nil))
			}
			return
		}
	}
}

// allowFor pins the probe to the job's own target: an IP target may only
// dial that address; a name target only that name, dialled at the address
// vetted for it. The scope verifier has already refused anything NewAllow
// would reject, but allowFor still returns the error so the caller can fail
// closed rather than hand probe.New a nil (unrestricted) allow list.
func allowFor(j Job) (*probe.Allow, error) {
	if j.IP.IsValid() {
		return probe.NewAllow(nil, []netip.Prefix{netip.PrefixFrom(j.IP, j.IP.BitLen())})
	}
	return probe.NewAllow([]string{j.Target.Host}, nil)
}

func attempts(jobs []Job) int {
	n := 0
	for _, j := range jobs {
		n += len(j.SNIs)
	}
	return n
}

func (r *Runner) register(c context.CancelFunc) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nextID++
	r.cancels[r.nextID] = c
	return r.nextID
}

func (r *Runner) unregister(id int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.cancels, id)
}

func (r *Runner) canaryPassed(sc *scope.Scope) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.canary[sc.ID] == sc.Version
}

func (r *Runner) markCanary(sc *scope.Scope) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.canary[sc.ID] = sc.Version
}

// maxAllowLineAddresses is how many distinct refused private addresses the log
// still lists; above it the log only counts them and says the owner changes the
// line on the collector.
const maxAllowLineAddresses = 100

// allowLineAdvice is the plain warning that goes before the line the operator
// is offered to copy. It is constant, so it may appear in a metadata-only log.
// It says nothing about a line: in metadata-only mode no line is shown, only
// this hint.
const allowLineAdvice = "these addresses come from an order by Meiscope; allow only those you know"

// allowLineReplaces is the phrase that goes with the offered line, saying it
// replaces the operator's own line. It is logged only beside a line, so a
// metadata-only log, which hides the line, never shows it.
const allowLineReplaces = "this line replaces the one you have"

// logInternalAllow writes one line about the private addresses the internal
// allow list refused during a run: the count, and a line the operator can paste
// to extend the list. It remembers which addresses it has offered (per order
// and version, bounded), so a later scan offers a line again only when it
// refuses an address that was not offered yet. A run that did not finish offers
// no line: its picture of the refused addresses is partial, so the line would
// be too, and it says so.
func (r *Runner) logInternalAllow(ctx context.Context, sc *scope.Scope, refused map[netip.Addr]struct{}, finished bool) {
	if len(refused) == 0 {
		return
	}
	key := orderKey{id: sc.ID, version: sc.Version}
	// "Not told yet" decides only whether to write: the count, the limit and
	// the line are taken from every address refused in this scan, so a later
	// scan that refuses an address offered before still lists it again instead
	// of dropping it from the line.
	r.mu.Lock()
	untold := 0
	for a := range refused {
		if _, ok := r.told[key][a]; !ok {
			untold++
		}
	}
	r.mu.Unlock()
	if untold == 0 {
		return
	}
	if !finished {
		// A scan that does not finish writes this count line at every scan on
		// purpose: it offers no line and tells none of its addresses, so the
		// next scan must say again what is still not scanned.
		r.o.Logger.WarnContext(ctx, "private addresses not scanned: not on MEISCOPE_INTERNAL_ALLOW",
			"scope", sc.ID, "version", sc.Version, "count", len(refused),
			"advice", "the scan did not finish, so no corrected line is offered")
		return
	}
	all := make([]netip.Addr, 0, len(refused))
	for a := range refused {
		all = append(all, a)
	}
	slices.SortFunc(all, func(x, y netip.Addr) int { return x.Compare(y) })
	r.mu.Lock()
	r.markTold(key, all)
	r.mu.Unlock()
	switch {
	case r.o.InternalAllowUnreadable:
		// The present line could not be read, so a corrected line would replace
		// entries the operator may still want: offer none, and say why.
		r.o.Logger.WarnContext(ctx, "private addresses not scanned: not on MEISCOPE_INTERNAL_ALLOW",
			"scope", sc.ID, "version", sc.Version, "count", len(all),
			"advice", "the internal allow line is not valid, so no corrected line is offered; fix it and restart the service")
	case len(all) > maxAllowLineAddresses:
		r.o.Logger.WarnContext(ctx, "private addresses not scanned: not on MEISCOPE_INTERNAL_ALLOW",
			"scope", sc.ID, "version", sc.Version, "count", len(all),
			"advice", "the owner changes MEISCOPE_INTERNAL_ALLOW on the collector")
	default:
		r.o.Logger.WarnContext(ctx, "private addresses not scanned: not on MEISCOPE_INTERNAL_ALLOW",
			"scope", sc.ID, "version", sc.Version, "count", len(all),
			"advice", allowLineAdvice,
			"line", r.allowLine(all),
			"replaces", allowLineReplaces)
	}
}

// touchTold records that key was offered now: it moves the key to the newest
// end of toldSeq and drops the oldest key above maxToldKeys. r.mu is held.
func (r *Runner) touchTold(key orderKey) {
	for i, k := range r.toldSeq {
		if k == key {
			r.toldSeq = append(r.toldSeq[:i], r.toldSeq[i+1:]...)
			break
		}
	}
	r.toldSeq = append(r.toldSeq, key)
	for len(r.toldSeq) > maxToldKeys {
		oldest := r.toldSeq[0]
		r.toldSeq = r.toldSeq[1:]
		delete(r.told, oldest)
		delete(r.toldAddrSeq, oldest)
	}
}

// markTold records that the addresses were offered for key: each address not
// yet told is added to told, in order, and above maxToldAddresses the oldest
// address is dropped. It then records that key was offered now. r.mu is held.
func (r *Runner) markTold(key orderKey, addrs []netip.Addr) {
	if r.told[key] == nil {
		r.told[key] = map[netip.Addr]struct{}{}
	}
	for _, a := range addrs {
		if _, ok := r.told[key][a]; ok {
			continue
		}
		r.told[key][a] = struct{}{}
		r.toldAddrSeq[key] = append(r.toldAddrSeq[key], a)
		for len(r.toldAddrSeq[key]) > maxToldAddresses {
			oldest := r.toldAddrSeq[key][0]
			r.toldAddrSeq[key] = r.toldAddrSeq[key][1:]
			delete(r.told[key], oldest)
		}
	}
	r.touchTold(key)
}

// allowLine is the ready assignment the operator may paste: the entries already
// in the allow list, kept exactly as they are, plus the refused private
// addresses that are not on the deny list or in the always-refused block.
func (r *Runner) allowLine(refused []netip.Addr) string {
	entries := make([]string, 0, len(refused))
	seen := map[string]bool{}
	add := func(s string) {
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		entries = append(entries, s)
	}
	// The present entries are kept as they are, even when one of their
	// addresses is denied or always refused: the offered line must never take a
	// permission the operator already has away.
	if r.o.InternalAllow != nil {
		for _, e := range strings.Split(r.o.InternalAllow.String(), ",") {
			add(e)
		}
	}
	for _, a := range refused {
		if r.deniedOrForbidden(a) {
			continue
		}
		add(a.String())
	}
	return "MEISCOPE_INTERNAL_ALLOW='" + strings.Join(entries, ",") + "'"
}

// deniedOrForbidden reports whether a is on the internal deny list or in the
// always-refused block, so it must never be added to the offered allow line.
func (r *Runner) deniedOrForbidden(a netip.Addr) bool {
	if _, forbidden := probe.ClassifyAddr(a); forbidden {
		return true
	}
	return r.o.Deny.Contains(a)
}

// wouldRefuse reports whether a literal address would be refused by the
// always-refused block, the internal deny list or the internal allow list, so a
// dry run can say so for an IP target without connecting. It cannot judge a
// name, which the dry run does not resolve.
func (r *Runner) wouldRefuse(a netip.Addr) bool { return r.Refusal(a) != "" }

// Refusal names why the collector's own settings keep it from contacting the
// literal address a, in the words of the health report (health.Reason*), or
// returns "" when they allow it. The order is the probe's: the always-refused
// block wins over both lists, and the deny list wins over the allow list.
func (r *Runner) Refusal(a netip.Addr) string {
	if _, forbidden := probe.ClassifyAddr(a); forbidden {
		return health.ReasonAlwaysRefused
	}
	if r.o.Deny.Contains(a) {
		return health.ReasonDenied
	}
	if !r.o.InternalAllow.Allows(a) {
		return health.ReasonNotInAllow
	}
	return ""
}
