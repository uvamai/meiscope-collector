package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/ct"
	"github.com/uvamai/meiscope-collector/internal/egress"
	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/scopesync"
	"github.com/uvamai/meiscope-collector/internal/settings"
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/submit"
	"github.com/uvamai/meiscope-collector/internal/winservice"
)

// Settings of an enrolled collector's run (docs/install.md).
const (
	envScopeRefresh = "MEISCOPE_SCOPE_REFRESH"
	envCTInterval   = "MEISCOPE_CT_INTERVAL"

	defaultCTInterval = time.Hour
	minCTInterval     = 15 * time.Minute
	maxCTInterval     = 24 * time.Hour

	// Files kept next to the identity unless their variables say otherwise.
	scopeVersionsFile = "scope-versions.json" // MEISCOPE_SCOPE_STATE_FILE
	ctStateFile       = "ct-state.json"       // MEISCOPE_CT_STATE_FILE
)

// durationSetting reads a duration variable bounded to [lo, hi]; with
// allowOff, "off" or "0" turns the feature off (0).
func durationSetting(getenv func(string) string, name string, def, lo, hi time.Duration, allowOff bool) (time.Duration, error) {
	v := strings.TrimSpace(getenv(name))
	if v == "" {
		return def, nil
	}
	if allowOff && (v == "off" || v == "0") {
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	if d < lo || d > hi {
		return 0, fmt.Errorf("%s: must be between %s and %s, got %s", name, lo, hi, v)
	}
	return d, nil
}

// checkSettings returns why "run" would end with these settings, or nil. In a log
// that must hold no name the error only names the setting. Nothing is called and no
// file is read. A line of addresses that cannot be read is no reason: the
// certificate is still renewed then.
func checkSettings(getenv func(string) string) error {
	_, err := platform.LoadConfig(getenv)
	if err == nil {
		_, err = durationSetting(getenv, envScopeRefresh, scopesync.DefaultRefresh, scopesync.MinRefresh, scopesync.MaxRefresh, false)
	}
	var ctEvery time.Duration
	if err == nil {
		ctEvery, err = durationSetting(getenv, envCTInterval, defaultCTInterval, minCTInterval, maxCTInterval, true)
	}
	if err == nil && ctEvery > 0 {
		_, err = ct.LoadConfig(getenv)
	}
	if err == nil {
		_, err = networkSearch(getenv)
	}
	if err == nil {
		_, err = egress.Transport(egress.Config{ProxyURL: egress.LoadConfig(getenv).ProxyURL}, nil, egress.Options{})
	}
	return badSetting(err)
}

// badSetting is err, which begins with the name of a setting and can hold its
// value, with a text that holds the name only.
func badSetting(err error) error {
	if err == nil {
		return nil
	}
	name, _, _ := strings.Cut(err.Error(), ":")
	if !slices.Contains(settings.Names(), name) {
		return err
	}
	return &toldError{text: err.Error(), noName: name + ": this value cannot be used", err: err}
}

// sameURL compares two core URLs, ignoring a trailing slash.
func sameURL(a, b string) bool { return plainURL(a) == plainURL(b) }

// plainURL is a core URL in the form in which two of them are compared.
func plainURL(s string) string { return strings.TrimRight(strings.TrimSpace(s), "/") }

// errNotEnrolled is a release build's refusal to submit from a host with no
// identity in dir.
func errNotEnrolled(dir string) error {
	return tell("this host is not enrolled: observations are sent to the core only from an enrolled host; run \"meiscope-collector enrol\" (docs/install.md), or unset MEISCOPE_CORE_URL for a dry run",
		fmt.Errorf("this host is not enrolled (no identity in %s): observations are sent to the core only with the collector certificate, over the pinned connection made at enrolment; run \"meiscope-collector enrol\" (docs/install.md), or unset MEISCOPE_CORE_URL for a dry run", dir))
}

// unenrolledWarning is what a development build logs before it submits from
// a host with no identity. The attribute "trusts" names what the core's
// certificate is checked against instead of the pinned CA.
const unenrolledWarning = "this host is not enrolled (no identity in the state directory) and this is a development build: the core is reached without a collector certificate and its TLS certificate is not checked against a pinned CA; release builds refuse to submit (docs/install.md)"

// enrolledCoreClient returns the client that a standalone command (adapter
// run, ct-poll) uses for the core at coreURL when this host is enrolled:
// like run, it presents the collector certificate and trusts only the CA
// bundle pinned at enrolment, never the system roots or MEISCOPE_CA_BUNDLE.
// With no identity in the state directory a release build refuses
// (errNotEnrolled); a development build returns nil and the caller keeps its
// own client. A state directory that cannot be read, an identity that cannot
// be loaded or one that belongs to another core is an error in every build:
// the command never falls back to the system roots on an enrolled host. The identity is only read; the certificate is
// renewed by run. base carries the proxy settings and is cloned; nil builds
// it from the egress settings, as run does. The store the client presents
// is returned with it, for renewedSince.
//
// held says that the command holds the lock under which an enrolled host
// collects (holdMode). Without it an identity is refused: an enrolment ended
// after the command had looked, and nothing would keep a change of the setup
// away while the command runs.
func enrolledCoreClient(held bool, getenv func(string) string, coreURL string, base *http.Transport, creds credential.Source, timeout time.Duration) (*http.Client, *identity.Store, error) {
	dir := stateDir(getenv)
	enrolled, err := identity.Exists(dir)
	if err != nil {
		return nil, nil, err
	}
	if !enrolled {
		if !unenrolledSubmitAllowed {
			return nil, nil, errNotEnrolled(dir)
		}
		return nil, nil, nil // development build, not enrolled: no pinned client
	}
	if !held {
		return nil, nil, tell("this collector was enrolled a moment ago: run the command again", fmt.Errorf("this collector was enrolled a moment ago (identity in %s): run the command again", dir))
	}
	store, err := identity.Load(dir)
	if err != nil {
		return nil, nil, err
	}
	if !sameURL(coreURL, store.CoreURL()) {
		return nil, nil, tell("MEISCOPE_CORE_URL is not the core this collector enrolled with: set it to that core, or enrol again against the new core", fmt.Errorf("MEISCOPE_CORE_URL is %s, but this collector enrolled with the core at %s: set MEISCOPE_CORE_URL to that core, or enrol again against the new core",
			platform.RedactURL(coreURL), platform.RedactURL(store.CoreURL())))
	}
	if base == nil {
		// As in run, MEISCOPE_CA_BUNDLE is not read: this transport only
		// reaches the core, which is trusted through the pinned bundle, and
		// a file this user cannot read must not stop the command.
		ecfg := egress.LoadConfig(getenv)
		ecfg.CABundle = ""
		if base, err = egress.Transport(ecfg, creds, egress.Options{}); err != nil {
			return nil, nil, err
		}
	}
	return egress.Client(egress.Redacted(base, store.Transport(base)), timeout), store, nil
}

// renewedSince answers the core's 401 in adapter run --every and ct-poll
// --every. They load the identity once, at start, so a long-lived one
// outlives a renewal by the service, whose certificate the core then refuses. It reads the identity again, once per 401, and reports
// whether the service renewed the certificate since; the client then
// presents the renewed one and the command goes on. Otherwise it stops.
func renewedSince(store *identity.Store, log *slog.Logger) bool {
	if store == nil {
		return false // a development build on a host that is not enrolled
	}
	ok, err := store.Reload()
	if err != nil {
		log.Warn("the identity could not be read again after the core's 401", "error", err)
	}
	if ok {
		log.Info("the core refused the certificate this command started with; the service has renewed it since: going on with the renewed one")
	}
	return ok
}

// reloadExpired is called by adapter run and ct-poll before each cycle. Once
// the certificate in use has expired the TLS handshake fails, so the core
// never answers the 401 that renewedSince waits for, and a long-lived
// command would fail every cycle although the service has renewed the
// certificate. It reads the identity again then; Reload
// takes only a later certificate of the same collector and core. With none
// on disk the command goes on as it is and looks again before its next cycle.
//
// The expiry is judged by the local clock. With a clock that is behind, the
// handshakes fail and nothing is read again until the clock passes the
// expiry. The failed handshake is no better signal: the core's TLS alert
// ("expired certificate") is lost in most submissions of 100 kB or more,
// where the connection breaks while the body is still being written.
func reloadExpired(store *identity.Store, clk clock.Clock, log *slog.Logger) {
	if store == nil || clk.Now().Before(store.NotAfter()) {
		return
	}
	expired := store.NotAfter()
	ok, err := store.Reload()
	switch {
	case err != nil:
		log.Warn("the collector certificate has expired and the identity could not be read again", "not_after", expired, "error", err)
	case ok:
		log.Info("the certificate this command held has expired; the service has renewed it since: going on with the renewed one", "expired", expired, "not_after", store.NotAfter())
	default:
		log.Warn("by the clock of this host the collector certificate has expired, and no renewed one is in the state directory: if the clock is right, the core refuses the connection; if not, correct it", "not_after", expired)
	}
}

// enrolledDeps are the injectable parts of an enrolled run (tests replace them).
type enrolledDeps struct {
	clk clock.Clock
	// base is the transport to the core before the identity is layered on
	// it; nil builds it from the egress settings (proxy, MEISCOPE_NO_PROXY).
	base  *http.Transport
	ct    ctDeps // its clk is replaced by clk
	creds credentialSource
	// saveFirst is enrol.Renewer.SaveFirst.
	saveFirst bool
}

func defaultEnrolledDeps() enrolledDeps {
	return enrolledDeps{clk: clock.System{}, ct: defaultCTDeps(), creds: defaultCredentialSource, saveFirst: fsutil.NamesCanBeLost}
}

// enrolledRuntime is a collector enrolled with "meiscope-collector enrol":
// every call to the core goes over mTLS with its identity, from one process
// that renews the certificate, refreshes the signed scopes and polls
// Certificate Transparency for the owned domains.
type enrolledRuntime struct {
	// coreReady is set once the mode lock and the mode are in hand: before it
	// the scan-state ask does not call the core.
	coreReady atomic.Bool
	store     *identity.Store
	sub       *submit.Client
	scopes    *scopesync.Set
	sched     *probeSchedule // probes the scopes in scopes; stopped on expiry
	renewer   *enrol.Renewer
	refresh   time.Duration
	ctEvery   time.Duration
	ctPoll    func(context.Context) error // nil when CT polling is off
	clk       clock.Clock
	log       *slog.Logger
	shown     *logMode // the mode of log; nil in tests

	readMode func(context.Context) (privacy.Policy, error) // see loadMode

	dm *dataMode // reads the core's answer about its data mode; the gate of submissions

	mu        sync.Mutex
	mode      *statedir.Lock // nothing is scanned or polled without it (waitForMode)
	policy    privacy.Policy // the zero one, with which nothing is scanned or polled, until loadMode
	policyErr error          // why there is none
	// The mode that loadMode accepted at the start, and why it did not. The
	// one-minute re-check of the credential file (checkCredentialFile) may take
	// the mode away and may give back only this one; a service that started
	// blocked (startErr != nil) stays blocked until it is restarted.
	startPolicy privacy.Policy
	startErr    error
	// rechecking is set while the re-check has blocked the service, so that it
	// looks again every minute until both files are right again.
	rechecking   bool
	denyErr      error // why the internal deny line cannot be read: every scan is refused
	denyMissing  bool  // MEISCOPE_INTERNAL_DENY is not set: only the always-refused classes apply
	allowErr     error // why the internal allow line cannot be read: no private address is scanned
	allowMissing bool  // MEISCOPE_INTERNAL_ALLOW is not set: no private address is scanned
	expired      bool
	// The core answered 401 to an mTLS call: refusedAt is when it first did
	// with the certificate generation refusedGen, and refused is set once
	// that is confirmed (noteCoreAnswer).
	refusedGen uint64
	refusedAt  time.Time
	refused    bool
	ctStop     context.CancelFunc // cancels the CT poll in progress; nil when none
	ctLast     time.Time
	ctErr      error

	credPaths   []credential.FileSource
	credStates  []credFileState
	credAtStart []credFileState // the files as watchCredentialFile first saw them
	credChecked time.Time
	// keySeen is set when the re-check found a hostname key without a mark
	// (errSetupNotFinished): the block stays until the service is restarted.
	keySeen bool
	// modeLoaded is set by loadMode, once, before which no re-check may run.
	modeLoaded bool
}

// newEnrolledRuntime loads the identity in the state directory and checks
// the configuration against it.
func newEnrolledRuntime(getenv func(string) string, cfg platform.Config, log *slog.Logger, deps enrolledDeps) (*enrolledRuntime, error) {
	dir := stateDir(getenv)
	if getenv(envScopeFile) != "" {
		return nil, tell(envScopeFile+" is set, but this collector is enrolled and takes its scopes from the core: unset it and "+envScopeKeys, fmt.Errorf("%s is set, but this collector is enrolled (identity in %s) and takes its scopes from the core: unset %s and %s",
			envScopeFile, dir, envScopeFile, envScopeKeys))
	}
	store, err := identity.Load(dir)
	if err != nil {
		return nil, err
	}
	if cfg.CoreURL != "" && !sameURL(cfg.CoreURL, store.CoreURL()) {
		return nil, tell("MEISCOPE_CORE_URL is not the core this collector enrolled with: unset it, or enrol again against the new core", fmt.Errorf("MEISCOPE_CORE_URL is %s, but this collector enrolled with the core at %s: unset MEISCOPE_CORE_URL, or enrol again against the new core",
			platform.RedactURL(cfg.CoreURL), platform.RedactURL(store.CoreURL())))
	}
	refresh, err := durationSetting(getenv, envScopeRefresh, scopesync.DefaultRefresh, scopesync.MinRefresh, scopesync.MaxRefresh, false)
	if err != nil {
		return nil, err
	}
	ctEvery, err := durationSetting(getenv, envCTInterval, defaultCTInterval, minCTInterval, maxCTInterval, true)
	if err != nil {
		return nil, err
	}
	searchOn, err := networkSearch(getenv)
	if err != nil {
		return nil, badSetting(err)
	}
	creds, err := deps.creds(getenv)
	if err != nil {
		return nil, err
	}
	base := deps.base
	if base == nil {
		// MEISCOPE_CA_BUNDLE is not read: this transport only reaches the
		// core, which is trusted through the bundle pinned at enrolment, and
		// a file the service user cannot read must not stop the service.
		ecfg := egress.LoadConfig(getenv)
		ecfg.CABundle = ""
		if base, err = egress.Transport(ecfg, creds, egress.Options{}); err != nil {
			return nil, err
		}
	}
	// One mTLS client for every call to the core: it presents the current
	// certificate and trusts only the CA bundle pinned at enrolment. Every
	// answer on it (scope fetch, submission, owned domains, renewal) is
	// watched for a core that refuses this collector (noteCoreAnswer).
	var rt *enrolledRuntime // set below, before the first request
	hc := egress.Client(egress.Redacted(base, &answerWatch{next: store.Transport(base), gen: store.Generation, note: func(ctx context.Context, gen uint64, status int) {
		rt.noteCoreAnswer(ctx, gen, status)
	}}), time.Minute)
	// Until the mode is read nothing is sent; renewal, scopes and owned domains
	// do not pass the gate. The gate also reads the core's answer about its own
	// data mode and gates sending on it.
	mode := modeSource(func() privacy.Policy { return rt.currentMode() })
	dm := newDataMode(mode, deps.clk, log, true, stopFilePath(getenv))
	sub, err := submit.New(store.CoreURL(), hc, dm, submit.WithClock(deps.clk), submit.WithUserAgent(userAgent()), submit.WithLogger(log),
		submit.WithDataMode(dm.header), submit.WithDataModeAnswer(dm.note))
	if err != nil {
		return nil, err
	}
	ecl, err := enrol.New(store.CoreURL(), hc, userAgent())
	if err != nil {
		return nil, err
	}
	trackerPath := getenv(envScopeState)
	if trackerPath == "" {
		trackerPath = filepath.Join(dir, scopeVersionsFile)
	}
	tr, err := scope.LoadTracker(trackerPath)
	if err != nil {
		return nil, err
	}
	keys := func() (scope.Keyring, error) { return scopesync.KeyringFrom(store.ScopeKeys()) }
	if _, err := keys(); err != nil {
		return nil, fmt.Errorf("pinned scope-signing keys in %s: %w", dir, err)
	}
	rt = &enrolledRuntime{
		store: store, sub: sub, dm: dm, refresh: refresh, ctEvery: ctEvery, clk: deps.clk, log: log,
		renewer:  &enrol.Renewer{Store: store, Client: ecl, Clock: deps.clk, Log: log, SaveFirst: deps.saveFirst, ErrorText: func(err error) string { return rt.shown.text(err) }},
		readMode: func(ctx context.Context) (privacy.Policy, error) { return modeToCollect(ctx, getenv, true) },
	}
	rt.scopes = scopesync.New(sub.Scopes, keys, tr, deps.clk, log)
	rt.scopes.ErrorText = rt.renewer.ErrorText
	// The probe schedule runs exactly the scopes the set holds now and
	// verifies each again against the pinned keys, read on every tick (a
	// renewal may rotate them). Nothing runs once the collector certificate
	// has ended, even before the renewer notices, and no run outlives it.
	// The schedule keeps its own in-memory version record; the set's record
	// on disk already refuses rollbacks.
	schedTracker, err := scope.LoadTracker("")
	if err != nil {
		return nil, err
	}
	deny, err := loadInternalDeny(getenv)
	rt.denyMissing = err == nil && strings.TrimSpace(getenv(envInternalDeny)) == ""
	if err != nil {
		// An unreadable deny line must not end the service: its certificate
		// would no longer be renewed. The schedule then refuses every scan as
		// a whole, and /status says why, while renewal and the scope fetch go
		// on.
		rt.denyErr = err
		deny = nil
		if ctEvery == 0 {
			rt.log.ErrorContext(context.Background(), blockedByDenyNoCTMessage, "error", err)
		} else {
			rt.log.ErrorContext(context.Background(), blockedByDenyMessage, "error", err)
		}
	}
	allow, allowErr := loadInternalAllow(getenv)
	var allowUnreadable bool
	switch {
	case allowErr != nil:
		// An unreadable allow line does not stop the service or block scanning:
		// it only means no private address is scanned, exactly as with no line,
		// and public targets still run. The log names the setting and the bad
		// entry; /status says internal_allow is unreadable.
		rt.allowErr = allowErr
		allow = nil
		allowUnreadable = true
		rt.log.ErrorContext(context.Background(), allowUnreadableMessage, "error", allowErr)
	case allow == nil:
		// The setting is not there: no private address is scanned, and one
		// message at the start says so. /status says internal_allow is missing.
		rt.allowMissing = true
		rt.log.WarnContext(context.Background(), allowMissingMessage)
	}
	rt.sched = newSchedule(func() ([]scope.Signed, error) {
		if !rt.mayCollect() || !rt.dm.collectingAllowed() || rt.denyErr != nil {
			return nil, nil
		}
		return rt.scopes.Signed(), nil
	}, keys, schedTracker, log, deny, allow, allowUnreadable)
	rt.sched.deadline = store.NotAfter
	rt.sched.clk = deps.clk
	rt.sched.keepStops(dir)
	rt.sched.keepSearch(dir, searchOn)
	rt.sched.search.hashed = func() bool {
		p := rt.currentMode()
		return !p.Valid() || p.Hashed()
	}
	rt.sched.scanState = func(ctx context.Context, known, searchKnown uint64) (submit.ScanState, error) {
		// No call to the core before the mode lock and the mode are in hand,
		// nor from a collector that may not collect: that is no answer.
		if !rt.coreReady.Load() || !rt.mayCollect() {
			return submit.ScanState{}, errNotReady
		}
		return sub.ScanStateOf(ctx, known, searchKnown)
	}
	send := submitTo(dm, sub, log)
	rt.sched.submit = func(ctx context.Context, obs []submit.Observation) error {
		// A refused collector sends nothing: what the cancelled run gathered
		// under scopes the core has withdrawn is discarded.
		if rt.isRefused() {
			log.WarnContext(ctx, discardedMessage, "count", len(obs))
			return nil
		}
		return send(ctx, obs)
	}
	if ctEvery > 0 {
		ctCfg, err := ct.LoadConfig(getenv)
		if err != nil {
			return nil, err
		}
		if ctCfg.StateFile == "" {
			ctCfg.StateFile = filepath.Join(dir, ctStateFile)
		}
		if len(ctCfg.Domains) > 0 {
			log.Warn("MEISCOPE_CT_DOMAINS is ignored: the owned domains come from the core")
		}
		ctd := deps.ct
		ctd.clk = deps.clk
		if ctd.rt, err = ctTransport(getenv, ctd, creds); err != nil {
			return nil, err
		}
		poller, st, err := ctSetup(ctCfg, ctd, creds, log)
		if err != nil {
			return nil, err
		}
		rt.ctPoll = func(ctx context.Context) error {
			return pollOnce(ctx, poller, st, ctCfg.StateFile, dm, sub, "", io.Discard, log)
		}
	}
	rt.watchCredentialFile(getenv)
	return rt, nil
}

// run calls the core until ctx ends or the certificate expires while it runs: renewal,
// scope refresh and CT polling, each in its own goroutine. It returns when
// all of them have stopped. Without the lock of the state directory only the
// renewal runs, and without a mode only that and the scope refresh. After an expiry nothing calls the core again.
func (rt *enrolledRuntime) run(ctx context.Context) {
	ctInterval := "off"
	if rt.ctPoll != nil {
		ctInterval = rt.ctEvery.String()
	}
	rt.log.InfoContext(ctx, "enrolled collector running", "collector_id", rt.store.CollectorID(), "core_url", platform.RedactURL(rt.store.CoreURL()),
		"certificate_not_after", rt.store.NotAfter(), "renew_at", rt.store.RenewAt(),
		"scope_refresh", rt.refresh.String(), "ct_interval", ctInterval)
	rt.renewer.Settle(ctx) // before anything calls the core
	if !rt.outlastWrongClock(ctx) {
		return
	}
	coreCtx, stop := context.WithCancel(ctx)
	defer stop()
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := rt.renewer.Run(coreCtx); errors.Is(err, enrol.ErrExpired) {
			winservice.Report(ctx, winservice.CertificateExpired)
			rt.expire()
			stop()
		}
	})
	wg.Go(func() {
		if !rt.waitForMode(coreCtx) {
			return
		}
		loaded := rt.loadMode(coreCtx)
		rt.coreReady.Store(true)
		if loaded && rt.ctPoll != nil {
			wg.Go(func() { ctLoop(coreCtx, rt.clk, rt.ctEvery, rt.pollCT, rt.log) })
		}
		if loaded && healthSendReady {
			wg.Go(func() { rt.healthLoop(coreCtx) })
		}
		rt.scopes.Run(coreCtx, rt.refresh) // the schedule has no scopes before, and none without a mode
	})
	wg.Wait()
}

// certificateExpired is why nothing runs, in the log and in GET /status.
const certificateExpired = "the collector certificate expired"

// expiredLook is how often a collector looks at the clock again whose certificate
// has ended at the start.
const expiredLook = time.Minute

// outlastWrongClock returns when the certificate has not ended by the clock, or
// false when ctx ends first. A host can start with a wrong clock and get the right
// one from its time server later. Until then nothing calls the core. A certificate
// that has really ended is waited for until somebody stops the collector.
func (rt *enrolledRuntime) outlastWrongClock(ctx context.Context) bool {
	valid := func() bool { return rt.clk.Now().Before(rt.store.NotAfter()) }
	if valid() {
		return true
	}
	winservice.Report(ctx, winservice.CertificateExpired)
	_, _ = rt.renewer.Step(ctx) // logs and records the expiry; calls nothing
	rt.setExpired(true)
	for !valid() {
		if rt.clk.Sleep(ctx, expiredLook) != nil {
			return false
		}
		rt.renewer.Settle(ctx) // a saved renewal that could not be read before
	}
	rt.setExpired(false)
	winservice.Report(ctx, winservice.CertificateValid)
	rt.log.InfoContext(ctx, "by the clock of this host the collector certificate has not ended any more: going on", "certificate_not_after", rt.store.NotAfter())
	return true
}

func (rt *enrolledRuntime) setExpired(yes bool) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.expired = yes
}

// expire stops everything that would call the core with a dead certificate.
func (rt *enrolledRuntime) expire() {
	rt.setExpired(true)
	rt.scopes.Stop(certificateExpired)
	rt.sched.stopAll(certificateExpired)
}

func (rt *enrolledRuntime) isExpired() bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.expired
}

// refusedMessage is logged once when the core's refusal is confirmed.
const refusedMessage = "the core refused this collector's certificate (HTTP 401): it was probably revoked or retired in the portal; nothing is scanned or sent. If this is unexpected ask your Meiscope admin; to remove the collector see docs/install.md 'Removing a collector'"

// discardedMessage is logged for the results of a run that ends while the
// core refuses the collector.
const discardedMessage = "observations discarded: the core refuses this collector's certificate, so nothing is sent"

// answerWatch is the round tripper of every mTLS call to the core: it
// passes the HTTP status of each answer, with the certificate generation in
// effect when the request was sent, to note.
type answerWatch struct {
	next http.RoundTripper
	gen  func() uint64
	note func(ctx context.Context, gen uint64, status int)
}

func (w *answerWatch) RoundTrip(r *http.Request) (*http.Response, error) {
	// Read before the call: the request presents this certificate or, after
	// a renewal that lands meanwhile, a newer one, never an older one.
	gen := w.gen()
	resp, err := w.next.RoundTrip(r)
	if err == nil {
		w.note(r.Context(), gen, resp.StatusCode)
	}
	return resp, err
}

// CloseIdleConnections passes the call on (http.Client.CloseIdleConnections).
func (w *answerWatch) CloseIdleConnections() {
	if c, ok := w.next.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

// noteCoreAnswer follows the answer of the core, status, to an mTLS call
// made with certificate generation gen: a scope fetch, a submission, an
// owned-domains fetch or a renewal.
//
// HTTP 401 on an mTLS call is the pinned core's own answer: it does not know
// this certificate any more (the collector was revoked or retired). Nothing
// else counts: a network error, 5xx or 403 (source_ip_not_allowed) says
// nothing about the certificate. A 2xx answer says the core accepts it.
//
// One 401 is not acted on. The core keeps a superseded certificate valid
// only until its successor is first used (24 hours at most), and the
// collector switches to a renewed certificate as soon as it is saved, so a
// request sent just before the switch can be refused although the collector
// is in good standing. A 401 for a certificate that has been replaced since
// the request was sent is that case and is ignored. Otherwise the refusal is
// confirmed by a second 401 for the SAME certificate generation at least one
// refresh interval after the first; any 2xx in between forgets the first.
// Then the scopes are dropped: the schedule runs nothing and cancels a run
// in progress at its next tick. The fetch goes on at the refresh interval,
// and the first answer that accepts the certificate restores normal
// operation.
func (rt *enrolledRuntime) noteCoreAnswer(ctx context.Context, gen uint64, status int) {
	accepted := status >= 200 && status < 300
	is401 := status == http.StatusUnauthorized
	if !accepted && !is401 {
		return
	}
	current := rt.store.Generation()
	now := rt.clk.Now()
	rt.mu.Lock()
	entered, recovered := false, false
	since := rt.refusedAt
	switch {
	case accepted:
		recovered = rt.refused
		rt.refused, rt.refusedAt = false, time.Time{}
	case rt.refused || gen != current:
	case rt.refusedAt.IsZero() || gen != rt.refusedGen:
		rt.refusedGen, rt.refusedAt = gen, now
	case now.Sub(rt.refusedAt) >= rt.refresh:
		rt.refused, entered = true, true
		if rt.ctStop != nil {
			rt.ctStop() // a CT poll in progress submits nothing (pollCT)
		}
	}
	rt.mu.Unlock()
	switch {
	case entered:
		winservice.Report(ctx, winservice.CertificateRefused)
		rt.log.ErrorContext(ctx, refusedMessage, "collector_id", rt.store.CollectorID(), "refused_since", since)
		rt.scopes.Drop(ctx, "the core refused this collector's certificate")
	case recovered:
		rt.log.InfoContext(ctx, "the core accepts this collector's certificate again: scanning and sending resume",
			"collector_id", rt.store.CollectorID(), "refused_since", since)
	}
}

// isRefused reports whether the core's refusal of this collector is confirmed.
func (rt *enrolledRuntime) isRefused() bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.refused
}

// pollCT runs one CT poll and records its outcome for the status output.
// Nothing is polled, at the core or at a public CT service, on behalf of a
// collector the core refuses: no poll starts, and a poll in progress when the
// refusal is confirmed is cancelled there (noteCoreAnswer), so it submits
// nothing and keeps no progress; what it found is found again after recovery.
func (rt *enrolledRuntime) pollCT(ctx context.Context) error {
	if !rt.dm.collectingAllowed() {
		return nil // the core's answer does not allow polling
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	rt.mu.Lock()
	if rt.refused {
		rt.mu.Unlock()
		return nil
	}
	rt.ctStop = cancel
	rt.mu.Unlock()
	err := rt.ctPoll(ctx)
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.ctStop = nil
	if rt.refused {
		return nil
	}
	rt.ctLast, rt.ctErr = rt.clk.Now(), err
	return err
}

// credentialCheckEvery is how often the service looks whether the credential
// file changed or became unreadable.
const credentialCheckEvery = time.Minute

// credentialCheckSlack is the room the service gives the serve tick before it
// skips a check. The serve tick and credentialCheckEvery are both a minute; a
// tick that comes a little early must not push the check to the next minute.
const credentialCheckSlack = time.Second

// fileChangedMessage is logged once for a change of the credential file.
// It holds no path and no content.
const fileChangedMessage = "the credential file changed or cannot be read; the privacy mode and its key are checked again"

// credFileState is what the service remembers of one credential file: its
// bytes when it can be read, that it is not there, or that it cannot be read.
type credFileState struct {
	kind byte // 0 absent, 1 readable, 2 unreadable
	sum  [sha256.Size]byte
}

func readCredFileState(src credential.FileSource) credFileState {
	b, err := src.Raw()
	switch {
	case err == nil:
		return credFileState{kind: 1, sum: sha256.Sum256(b)}
	case errors.Is(err, fs.ErrNotExist):
		return credFileState{}
	default:
		return credFileState{kind: 2}
	}
}

// watchCredentialFile reads the credential files at the start: the one the
// settings name, and the one in the state directory when the settings name
// another.
func (rt *enrolledRuntime) watchCredentialFile(getenv func(string) string) {
	src, elsewhere, err := credentialFiles(getenv)
	if err != nil {
		return
	}
	places := []credential.FileSource{src}
	if elsewhere {
		places = append(places, defaultFiles(getenv))
	}
	rt.credPaths = places
	rt.credStates = make([]credFileState, len(places))
	for i, place := range places {
		rt.credStates[i] = readCredFileState(place)
	}
	rt.credAtStart = slices.Clone(rt.credStates)
	rt.credChecked = rt.clk.Now()
}

// checkCredentialFile re-reads the credential files once a minute. On a
// change of the bytes or when a file becomes unreadable it logs one line and
// runs the key checks again, which decide whether the service may go on. A
// service that started blocked stays blocked: the re-check never lifts that.
// While a re-check has blocked the service it looks again every minute, so
// that it resumes once both files are right again.
func (rt *enrolledRuntime) checkCredentialFile() {
	if len(rt.credPaths) == 0 {
		return
	}
	now := rt.clk.Now()
	if now.Add(credentialCheckSlack).Before(rt.credChecked.Add(credentialCheckEvery)) {
		return
	}
	rt.credChecked = now
	changed := false
	gone := false
	for i, place := range rt.credPaths {
		st := readCredFileState(place)
		gone = gone || st.kind == 0 && rt.credAtStart[i].kind != 0
		if st != rt.credStates[i] {
			rt.credStates[i] = st
			changed = true
		}
	}
	rt.mu.Lock()
	startErr, rechecking, modeLoaded, keySeen := rt.startErr, rt.rechecking, rt.modeLoaded, rt.keySeen
	rt.mu.Unlock()
	if startErr != nil || !modeLoaded {
		// A service that starts blocked stays blocked until it is restarted, and
		// one that has not loaded the mode yet does not re-check at all: a file
		// that is gone, or a key seen meanwhile, never lifts the block.
		return
	}
	if (!changed && !rechecking) || keySeen || (rechecking && gone) {
		return
	}
	if rt.readMode == nil {
		return
	}
	if changed {
		rt.log.Warn(fileChangedMessage)
	}
	rt.recheckMode()
}

// errModeChanged is the error of a re-check that found a privacy mode other
// than the one the service started with. A change of the mode needs a restart.
var errModeChanged = plain("the privacy mode changed since the service started; restart the service to collect in the new mode")

// recheckMode reads the mode again after a change of the credential file, or
// once a minute while an earlier re-check has blocked the service. It may take
// the mode away and may give back only the mode that loadMode accepted at the
// start, never another.
func (rt *enrolledRuntime) recheckMode() {
	p, err := rt.readMode(context.Background())
	rt.mu.Lock()
	startPolicy := rt.startPolicy
	wasBlocked := rt.policyErr != nil
	rt.keySeen = errors.Is(err, errSetupNotFinished)
	switch {
	case err != nil:
		rt.policy, rt.policyErr = privacy.Policy{}, err
	case p.Epoch() != startPolicy.Epoch() || p.KeyID() != startPolicy.KeyID():
		rt.policy, rt.policyErr = privacy.Policy{}, errModeChanged
	default:
		rt.policy, rt.policyErr = p, nil
	}
	rt.rechecking = rt.policyErr != nil
	result, policyErr := rt.policy, rt.policyErr
	rt.mu.Unlock()

	// The mode of the log follows the mode in effect: nothing is shown by name
	// while the service is blocked.
	rt.shown.set(result)

	// The stop is named with its reason, the resume without a path or a key.
	switch {
	case policyErr != nil && !wasBlocked:
		rt.log.ErrorContext(context.Background(), recheckBlockedMessage, "error", policyErr)
	case policyErr == nil && wasBlocked:
		rt.log.InfoContext(context.Background(), modeResumedMessage)
	}
}

// idle is called every idle interval by serve.
func (rt *enrolledRuntime) idle() {
	rt.checkCredentialFile()
	if rt.isExpired() {
		rt.log.Error("the collector certificate has expired: the collector no longer calls the core", "action", enrol.ErrExpired)
	}
}

// enrolledStatus is the GET /status answer: enrolment state, never secrets.
type enrolledStatus struct {
	Enrolled bool `json:"enrolled"`
	// Blocked is why nothing is probed: blockedByLock and blockedByMode stop
	// probing, CT polling and sending; blockedByDeny stops only probing (the
	// certificate is renewed, scopes are fetched and CT is polled); or empty.
	Blocked string `json:"blocked,omitempty"`
	// InternalAllow is the state of the internal allow line: internalAllowOK,
	// internalAllowMissing when the setting is not there, or
	// internalAllowUnreadable when the line cannot be read (no private address
	// is scanned then; public targets still run).
	InternalAllow string           `json:"internal_allow"`
	Privacy       privacyStatus    `json:"privacy"`
	CollectorID   string           `json:"collector_id"`
	CoreURL       string           `json:"core_url"`
	Certificate   certificateState `json:"certificate"`
	Scopes        scopesync.Status `json:"scopes"`
	Probing       scheduleStatus   `json:"probing"`
	CT            ctPollState      `json:"ct"`
	// Credentials is there when credentials come from a vault.
	Credentials *credentialStatus `json:"credentials,omitempty"`
}

// blockedByLock: the service does not hold statedir.PrivacyLock (waitForMode).
const blockedByLock = "state_directory_locked"

// blockedByMode: the mode does not allow it (loadMode). The log has the cause.
const blockedByMode = "privacy_mode"

// blockedByStop: a clear-mode host_not_masked, or the stop file it left,
// keeps the collector from scanning and sending until a genuine full answer.
const blockedByStop = "privacy_stop"

// privacyStatus says in which form observations are sent. KeyID and Dropped are
// there in metadata-only mode only. CoreMode is what the core reported its own
// data mode to be.
type privacyStatus struct {
	Mode  string `json:"mode"` // full, metadata_only or unknown
	KeyID string `json:"key_id,omitempty"`
	// CoreMode is what the core answered with the data-mode header: full,
	// metadata_only, unknown, or server_too_old; empty until it has answered.
	CoreMode string `json:"core_mode,omitempty"`
	// Dropped counts, by reason, the observations since the start that had no
	// form without names.
	Dropped map[privacy.Reason]int64 `json:"dropped,omitempty"`
}

func statusOf(p privacy.Policy) privacyStatus {
	switch {
	case !p.Valid():
		return privacyStatus{Mode: "unknown"}
	case p.KeyID() == "":
		return privacyStatus{Mode: modeFull}
	}
	return privacyStatus{Mode: modeMetadataOnly, KeyID: p.KeyID(), Dropped: privacy.DroppedTotals()}
}

// blockedByDeny: the internal deny line cannot be read. Scanning is refused as
// a whole; the certificate is still renewed and scopes are still fetched.
const blockedByDeny = "deny_line"

// blockedByDenyMessage is logged when the internal deny line cannot be read:
// probing stops until the line is fixed; the certificate is still renewed,
// scopes are still fetched and CT is still polled.
const blockedByDenyMessage = "nothing is probed: the internal deny line is not valid; the certificate is still renewed, scopes are still fetched and CT is still polled; fix the line and restart the service"

// blockedByDenyNoCTMessage is blockedByDenyMessage without the mention of CT,
// logged when CT polling is off.
const blockedByDenyNoCTMessage = "nothing is probed: the internal deny line is not valid; the certificate is still renewed and scopes are still fetched; fix the line and restart the service"

// allowUnreadableMessage is logged when the internal allow line cannot be read:
// the service keeps running, but no private address is scanned until the line
// is fixed. Public targets still run.
const allowUnreadableMessage = "private addresses are not scanned: the internal allow line is not valid; fix the line and restart the service"

// allowMissingMessage is logged once at the start when MEISCOPE_INTERNAL_ALLOW
// is not set: no private address is scanned until the setting names the private
// addresses and blocks this collector may scan.
const allowMissingMessage = "MEISCOPE_INTERNAL_ALLOW is not set: no private address is scanned; set it to list the private addresses and blocks this collector may scan (docs/install.md)"

// internalAllowOK, internalAllowMissing and internalAllowUnreadable are the
// values of the internal_allow field of GET /status.
const (
	internalAllowOK         = "ok"
	internalAllowMissing    = "missing"
	internalAllowUnreadable = "unreadable"
)

type certificateState struct {
	State     string              `json:"state"` // valid, renewal_failing, refused or expired
	NotBefore time.Time           `json:"not_before"`
	NotAfter  time.Time           `json:"not_after"`
	RenewAt   time.Time           `json:"renew_at"`
	Renewal   enrol.RenewalStatus `json:"renewal"`
	// RefusedSince is when the core first answered 401; only in state refused.
	RefusedSince time.Time `json:"refused_since,omitzero"`
}

type ctPollState struct {
	Enabled   bool      `json:"enabled"`
	Interval  string    `json:"interval,omitempty"`
	LastPoll  time.Time `json:"last_poll,omitzero"`
	LastError string    `json:"last_error,omitempty"`
}

func (rt *enrolledRuntime) status() enrolledStatus {
	rs := rt.renewer.Status()
	// One read of the refusal: a recovery in between would show "refused"
	// without refused_since.
	rt.mu.Lock()
	refused, refusedSince := rt.refused, rt.refusedAt
	rt.mu.Unlock()
	state := "valid"
	switch {
	case rt.isExpired() || rs.Expired || !rt.clk.Now().Before(rt.store.NotAfter()):
		state = "expired"
	case refused:
		state = "refused"
	case rs.Failures > 0:
		state = "renewal_failing"
	}
	st := enrolledStatus{
		Enrolled: true, CollectorID: rt.store.CollectorID(), CoreURL: platform.RedactURL(rt.store.CoreURL()),
		InternalAllow: internalAllowOK,
		Certificate: certificateState{
			State: state, NotBefore: rt.store.NotBefore(), NotAfter: rt.store.NotAfter(), RenewAt: rt.store.RenewAt(), Renewal: rs,
		},
		Scopes:  rt.scopes.Status(),
		Probing: rt.sched.status(),
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.expired { // also while the clock is looked at again (outlastWrongClock)
		st.Scopes.Stopped = certificateExpired
		if st.Probing.State == "active" {
			st.Probing.State = "stopped"
		}
	}
	if state == "refused" {
		st.Certificate.RefusedSince = refusedSince
		if st.Probing.State == "active" {
			st.Probing.State = "refused" // nothing runs, whatever the schedule would do
		}
	}
	switch {
	case state == "expired":
	case rt.mode == nil:
		st.Blocked = blockedByLock
	case rt.policyErr != nil:
		st.Blocked = blockedByMode
	case rt.denyErr != nil:
		st.Blocked = blockedByDeny
	case rt.dm.isEnded():
		st.Blocked = blockedByStop
	}
	switch {
	case rt.allowErr != nil:
		// An unreadable allow line is not a reason to block: public targets
		// still run, only private ones are refused.
		st.InternalAllow = internalAllowUnreadable
	case rt.allowMissing:
		st.InternalAllow = internalAllowMissing
	}
	st.Privacy = statusOf(rt.policy)
	st.Privacy.CoreMode = rt.dm.status()
	// CT polling starts only once the mode is loaded (run), so a service that
	// is blocked must not say that CT is enabled.
	st.CT = ctPollState{Enabled: rt.ctPoll != nil && rt.policy.Valid(), LastPoll: rt.ctLast, LastError: rt.shown.text(rt.ctErr)}
	if rt.ctPoll != nil {
		st.CT.Interval = rt.ctEvery.String()
	}
	st.Credentials = openReaders.status()
	return st
}

// handler adds GET /status to the local health listener.
func (rt *enrolledRuntime) handler(health http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", health)
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rt.status())
	})
	return mux
}
