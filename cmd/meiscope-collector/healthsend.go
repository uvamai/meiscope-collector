package main

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/uvamai/meiscope-collector/internal/health"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/scopesync"
	"github.com/uvamai/meiscope-collector/internal/search"
)

// healthSendReady starts the periodic health report. It waited for contract
// 0.13.1, which lets the parts the enrolled collector does not measure be
// absent ("not measured"), so that no made-up value is ever sent.
const healthSendReady = true

// healthEvery is how often the report goes. The core takes at most one a
// minute and answers 429 to more; the collector then waits for its next turn.
const healthEvery = 5 * time.Minute

// notMeasured is the one place for the parts of the report this collector
// does not measure: buffer, side, clock, expired_total, lost_to_damage and
// streams. They are left out (0.13.1: absent means not measured, never zero);
// a part gets a value here only once the runtime measures it.
func notMeasured(r *health.Report) {
	r.Buffer, r.Streams, r.Side, r.ExpiredTotal, r.LostToDamage, r.Clock = nil, nil, nil, nil, nil, nil
}

// The sender words of the contract (SenderState.state) that the runtime can
// tell. retrying is not among them: the enrolled runtime does not keep a
// sending state, and it is not guessed.
const (
	senderOK            = "ok"
	senderBlocked       = "blocked"
	senderMetadataOnly  = "metadata_only"
	senderModeUnknown   = "mode_unknown"
	senderServerTooOld  = "server_too_old"
	senderHashesRefused = "hashes_refused"
)

// senderState is what the core's answers say about sending now, in a word of
// SenderState. It reads the mode, so the dataMode lock is taken after it.
func (d *dataMode) senderState() string {
	hashing := d.hashing()
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case hashing && d.hashesRefused:
		return senderHashesRefused
	case !hashing && (d.ended || d.state == coreModeMetadataOnly):
		return senderMetadataOnly
	}
	switch d.state {
	case coreModeFull, coreModeMetadataOnly:
		return senderOK
	case coreModeServerTooOld:
		return senderServerTooOld
	default: // a word the core did not name, or no answer yet
		return senderModeUnknown
	}
}

// blockedReason is the SenderState.blocked_reason of a mode that was not
// loaded. Only the causes the collector can tell apart get their own word.
func blockedReason(err error) string {
	switch {
	case errors.Is(err, privacy.ErrNoPolicy):
		return "setting_missing"
	case errors.Is(err, errSetupNotFinished):
		return "init_missing"
	case errors.Is(err, privacy.ErrNoKey):
		return "key_missing"
	default:
		return "other"
	}
}

// refusedReason is the ScansState.refused_reason of a refused scope.
func refusedReason(err error) string {
	switch {
	case errors.Is(err, scope.ErrUnsigned), errors.Is(err, scope.ErrBadSignature):
		return "signature"
	case errors.Is(err, scope.ErrUnknownKey):
		return "unknown_key"
	case errors.Is(err, scope.ErrReplayed):
		return "version"
	case errors.Is(err, scope.ErrExpired), errors.Is(err, scope.ErrNotYetValid):
		return "validity"
	default:
		return "other"
	}
}

// healthInput is what the runtime knows now, read in one place so that the
// report is built from real states only (healthParts).
type healthInput struct {
	now         time.Time
	version     string
	sender      string // a word of SenderState; senderBlocked with blockReason
	blockReason string
	scopes      scopesync.Status
	refusedErr  error  // why the first scope of the last fetch was refused
	probing     string // scheduleStatus.State, or "refused" for a refused certificate
	blocked     bool   // nothing is scanned: mode, lock, deny line, stop, expiry
	lastDone    time.Time
	searches    []health.Search
	notAllowed  *health.NotAllowed
}

// scansWord is the ScansState.state of in.
func scansWord(in healthInput) string {
	switch {
	case in.blocked || in.probing == "stopped" || in.probing == "refused":
		return "blocked"
	case in.probing == "paused":
		return "paused"
	case in.scopes.Count == 0 && in.scopes.Refused > 0:
		return "scope_refused"
	case in.scopes.Count == 0:
		return "no_scope"
	default:
		return "ok"
	}
}

// healthSince remembers when the sender and scan words last changed: since is
// the first report of this process that saw the word, never an earlier time.
type healthSince struct {
	mu                sync.Mutex
	sender, scans     string
	senderAt, scansAt time.Time
}

func (h *healthSince) note(sender, scans string, now time.Time) (time.Time, time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if sender != h.sender || h.senderAt.IsZero() {
		h.sender, h.senderAt = sender, now
	}
	if scans != h.scans || h.scansAt.IsZero() {
		h.scans, h.scansAt = scans, now
	}
	return h.senderAt, h.scansAt
}

// healthParts builds the measured parts of the report from in: version,
// sender, scans, searches and not_allowed.
func healthParts(in healthInput, since *healthSince) health.Report {
	scans := health.Scans{
		State:    scansWord(in),
		Accepted: min(in.scopes.Count, 10000),
		Refused:  min(in.scopes.Refused, 10000),
	}
	if scans.State == "scope_refused" {
		scans.RefusedReason = refusedReason(in.refusedErr)
	}
	for _, t := range []struct {
		at  time.Time
		dst **time.Time
	}{{in.scopes.LastTry, &scans.LastAttempt}, {in.scopes.LastFetch, &scans.LastSuccess}, {in.lastDone, &scans.LastFinished}} {
		if !t.at.IsZero() {
			at := t.at
			*t.dst = &at
		}
	}
	sender := health.Sender{State: in.sender}
	if in.sender == senderBlocked {
		sender.BlockedReason = in.blockReason
	}
	sender.Since, scans.Since = since.note(in.sender, scans.State, in.now)
	return health.Report{
		SentAt: in.now, Version: in.version,
		Sender: sender, Scans: scans, Searches: in.searches,
		NotAllowed: in.notAllowed,
	}
}

// healthInput reads the runtime's states for one report.
func (rt *enrolledRuntime) healthInput() healthInput {
	st := rt.status()
	in := healthInput{
		now: rt.clk.Now(), version: platform.Version,
		scopes: st.Scopes, refusedErr: rt.scopes.FirstRefused(),
		probing: st.Probing.State,
		blocked: st.Blocked != "" || st.Certificate.State == "expired",
	}
	rt.mu.Lock()
	policyErr, policy := rt.policyErr, rt.policy
	rt.mu.Unlock()
	switch {
	case policyErr != nil || !policy.Valid():
		in.sender, in.blockReason = senderBlocked, blockedReason(policyErr)
	default:
		in.sender = rt.dm.senderState()
	}
	rt.sched.mu.Lock()
	in.lastDone = rt.sched.lastDone
	rt.sched.mu.Unlock()
	held := rt.scopes.Scopes()
	in.searches = rt.sched.searchReports(held)
	in.notAllowed = rt.notAllowed(held)
	return in
}

// notAllowed is the not_allowed part: the states of the two local lines and,
// per held scope, the entries the collector's own settings keep it from
// contacting. It is nil when both lines are ok and nothing is refused.
func (rt *enrolledRuntime) notAllowed(held []*scope.Scope) *health.NotAllowed {
	allow, deny := health.SettingOK, health.SettingOK
	switch {
	case rt.allowErr != nil:
		allow = health.SettingUnreadable
	case rt.allowMissing:
		allow = health.SettingMissing
	}
	switch {
	case rt.denyErr != nil:
		deny = health.SettingUnreadable
	case rt.denyMissing:
		deny = health.SettingMissing
	}
	scopes := make([]health.ScopeRefusals, 0, len(held))
	for _, sc := range held {
		scopes = append(scopes, rt.sched.notContacted(sc))
	}
	return health.BuildNotAllowed(allow, deny, scopes)
}

// notContacted lists the entries of sc the collector's own settings keep it
// from contacting. An address target and a search range are judged here
// without contacting anything (scope.(*Scope).NotContacted); a name target
// counts when the last full run of this version resolved it and a local
// setting refused the address, so the report itself never looks a name up.
func (s *probeSchedule) notContacted(sc *scope.Scope) health.ScopeRefusals {
	out := sc.NotContacted(s.run.Refusal)
	if sc.Search == nil {
		out.Refused = append(out.Refused, s.run.NamedRefusals(sc.ID, sc.Version)...)
		out.Total = len(out.Refused)
	}
	return out
}

// healthReport is the report to send now.
func (rt *enrolledRuntime) healthReport(since *healthSince) health.Report {
	r := healthParts(rt.healthInput(), since)
	notMeasured(&r)
	return r
}

// sendHealth builds, checks and sends one report.
func (rt *enrolledRuntime) sendHealth(ctx context.Context, since *healthSince) error {
	body, err := health.Encode(rt.healthReport(since))
	if err != nil {
		return err
	}
	return rt.sub.PostHealth(ctx, body)
}

// healthLoop sends the report every healthEvery until ctx ends. A report that
// is not sent is not sent again: the next one holds the same totals.
func (rt *enrolledRuntime) healthLoop(ctx context.Context) {
	var since healthSince
	var told bool
	t := time.NewTicker(healthEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		err := rt.sendHealth(ctx, &since)
		switch {
		case err == nil:
			told = false
		case !told && ctx.Err() == nil:
			told = true
			rt.log.WarnContext(ctx, "health report not sent; the next one goes at its turn", "error", rt.shown.text(err))
		}
	}
}

// searchReports is the searches part of the health report: the search whose
// position the collector keeps, judged against the order it holds now
// (held), or nil when there is none.
func (s *probeSchedule) searchReports(held []*scope.Scope) []health.Search {
	s.mu.Lock()
	path, ownAddrs := s.search.path, s.search.ownAddrs
	s.mu.Unlock()
	if path == "" {
		return nil
	}
	st, err := search.Load(path)
	if err != nil {
		return nil
	}
	var in search.ReportInput
	for _, sc := range held {
		if sc.ID != st.OrderID || sc.Search == nil {
			continue
		}
		hashed := s.isHashed()
		if in, err = search.ReportInputFrom(sc, hashed); err != nil {
			return nil
		}
		in.Refusal = s.run.SearchDialer(time.Duration(sc.Policy.ConnectTimeoutSeconds) * time.Second).Refusal
		// Not allowed: the order's own smallest-block rule (CheckHashedSearch)
		// or the collector's own settings refuse all of it.
		in.NotAllowed = sc.CheckHashedSearch(hashed) != nil || sc.SearchRefusedWhole(in.Refusal)
		in.LeftOut = sc.LeftOutBlocks(in.Refusal, hashed)
		break
	}
	if ownAddrs != nil {
		if in.Own, err = ownAddrs(); err != nil {
			return nil
		}
	}
	in.Now = s.clk.Now()
	in.PausedByPerson = s.run.Paused()
	if in.ScopeID == "" { // the order is gone: only the kept finished search
		in.OneNumber = s.isHashed()
	}
	return search.Searches(st, in)
}
