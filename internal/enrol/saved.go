package enrol

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/fs"
	"regexp"
	"time"

	"github.com/uvamai/meiscope-collector/internal/identity"
)

// UseAfter is how long a saved renewal waits after it was written out to the
// disk, and how long its file stays after it was used. No maker of a system
// promises a time; a write that is older than this is taken as safe.
const UseAfter = 30 * time.Second

// useAnyway is when a saved renewal is used although the system never said that
// it was written out: the core ends the old certificate 24 hours after the
// renewal in any case. It counts from when the certificate was issued, so a
// restart does not make it longer, and from when it was saved, in case the clock
// is wrong.
const useAnyway = 12 * time.Hour

type stage int

const (
	stageUnknown stage = iota // the disk was not looked at
	stageNone
	stageSaved
	stageUsed
)

// savedRenewal is what the renewer knows about identity.PendingFile.
type savedRenewal struct {
	stage   stage
	since   time.Time         // the stage began, as far as this process knows
	flushed time.Time         // the system first said that it is written out; zero: never
	leaf    *x509.Certificate // while it is not used
	said    string            // the last warning, to log each only once
	saidAt  time.Time         // when said was last logged
}

// A test replaces these.
var (
	flushRenewal  = (*identity.Store).FlushRenewal
	flushIdentity = (*identity.Store).FlushIdentity
)

// leafOf returns the certificate in cred, which SaveRenewal has checked.
func leafOf(cred identity.Credentials) *x509.Certificate {
	if b, _ := pem.Decode([]byte(cred.CertificateChain)); b != nil {
		if leaf, err := x509.ParseCertificate(b.Bytes); err == nil {
			return leaf
		}
	}
	return &x509.Certificate{}
}

// lookAgain is how long Settle waits before it tries again to read the saved
// file.
const lookAgain = 5 * time.Second

// Settle is called at the start, before anything else calls the core. When a
// renewal is saved, nobody can know whether it was used before the last stop. So
// it waits until the renewal is used, instead of calling the core with a
// certificate that has perhaps ended; also while the file cannot be read. It
// waits UseAfter at most: when the renewal cannot be used by then, the core is
// called with the old certificate, which it accepts or refuses, and Step goes on.
func (r *Renewer) Settle(ctx context.Context) {
	end := r.Clock.Now().Add(UseAfter)
	for {
		wait, busy := r.followSaved(ctx)
		rest := end.Sub(r.Clock.Now())
		if !busy || r.saved.stage == stageUsed || rest <= 0 {
			return
		}
		if r.saved.stage == stageUnknown {
			wait = lookAgain
		}
		if r.Clock.Sleep(ctx, min(wait, rest)) != nil {
			return
		}
	}
}

// followSaved does what is due for a saved renewal. busy says that nothing else
// is to be done before wait is over: no second renewal, and no end of the old
// certificate while a new one is there.
func (r *Renewer) followSaved(ctx context.Context) (wait time.Duration, busy bool) {
	if !r.SaveFirst || ctx.Err() != nil {
		return 0, ctx.Err() != nil
	}
	now := r.Clock.Now()
	if r.saved.stage == stageUnknown {
		state, leaf, err := r.Store.SavedRenewal()
		switch {
		case errors.Is(err, identity.ErrRenewalDeleted), errors.Is(err, identity.ErrRenewalDamaged):
			r.log().ErrorContext(ctx, "saved renewal not used", "collector_id", r.Store.CollectorID(), "error", err)
		case err != nil:
			if r.savedFailed(err) {
				r.log().WarnContext(ctx, "saved renewal: cannot tell whether it belongs to this collector; trying again", "error", err)
			}
			return UseAfter, true
		}
		r.saved = savedRenewal{stage: stageNone}
		switch state {
		case identity.NoRenewal:
		case identity.RenewalSaved:
			r.saved = savedRenewal{stage: stageSaved, since: now, leaf: leaf}
			r.log().InfoContext(ctx, "a renewed collector certificate was saved before the last stop", "collector_id", r.Store.CollectorID())
		case identity.RenewalUsed:
			return r.use(ctx)
		}
	}
	// The system's clock counts on when somebody sets it; one that does not
	// must not make a wait longer.
	for _, at := range []*time.Time{&r.saved.since, &r.saved.flushed} {
		if now.Before(*at) {
			*at = now
		}
	}
	switch r.saved.stage {
	case stageUnknown, stageNone:
	case stageSaved:
		if !now.Before(r.saved.leaf.NotAfter) {
			return 0, false // it ended too
		}
		return r.waitToUse(ctx, now)
	case stageUsed:
		return r.waitToDrop(ctx, now)
	}
	return 0, false
}

func (r *Renewer) waitToUse(ctx context.Context, now time.Time) (time.Duration, bool) {
	if rest := restOf(now, r.saved.flushed); rest > 0 {
		return rest, true
	}
	err := flushRenewal(r.Store)
	switch late := now.Sub(r.saved.since) >= useAnyway || now.Sub(r.saved.leaf.NotBefore) >= useAnyway || !now.Before(r.Store.NotAfter()); {
	case err == nil && r.saved.flushed.IsZero():
		r.saved.flushed = r.Clock.Now() // a flush can take long, and only its end counts
		return UseAfter, true
	case err == nil:
	case errors.Is(err, fs.ErrNotExist): // UseRenewal finds that too
	case !late:
		if r.savedFailed(err) {
			r.log().WarnContext(ctx, "the renewed collector certificate is not surely on the disk yet and is not used; trying again", "error", err)
		}
		return UseAfter, true
	default:
		r.log().ErrorContext(ctx, "the renewed collector certificate is used although the system did not confirm that it is on the disk: after a power loss now this collector may have to be enrolled again",
			"collector_id", r.Store.CollectorID(), "error", err)
	}
	return r.use(ctx)
}

// use makes the saved renewal the identity.
func (r *Renewer) use(ctx context.Context) (time.Duration, bool) {
	err := r.withRoom(ctx, r.Store.UseRenewal)
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, identity.ErrRenewalDeleted), errors.Is(err, identity.ErrRenewalDamaged):
		r.log().ErrorContext(ctx, "saved renewal not used", "collector_id", r.Store.CollectorID(), "error", err)
		r.saved = savedRenewal{stage: stageNone}
		return 0, false
	case err != nil:
		if r.savedFailed(err) {
			r.log().WarnContext(ctx, "the saved renewal could not be put in place; trying again", "error", err)
		}
		return UseAfter, true
	}
	now := r.Clock.Now()
	r.saved = savedRenewal{stage: stageUsed, since: now}
	r.mu.Lock()
	r.failures, r.lastRenewed = 0, now // the last error stays until another one comes
	r.mu.Unlock()
	r.log().InfoContext(ctx, "collector certificate renewed",
		"collector_id", r.Store.CollectorID(), "not_after", r.Store.NotAfter(), "renew_at", r.Store.RenewAt())
	return r.waitToDrop(ctx, now)
}

// waitToDrop removes the saved file when the identity itself is surely on the
// disk, which takes the same two flushes. Until then it stays, which costs
// nothing; the next renewal replaces it.
func (r *Renewer) waitToDrop(ctx context.Context, now time.Time) (time.Duration, bool) {
	if rest := restOf(now, r.saved.flushed); rest > 0 {
		return rest, true
	}
	err := flushIdentity(r.Store)
	if err == nil && r.saved.flushed.IsZero() {
		r.saved.flushed = r.Clock.Now()
		return UseAfter, true
	}
	if err == nil {
		err = r.Store.DropRenewal()
	}
	if err != nil {
		if r.isNew(err) {
			r.log().WarnContext(ctx, "the file of the last renewal stays for now; trying again", "error", err)
		}
		return UseAfter, now.Before(r.Store.RenewAt())
	}
	r.saved = savedRenewal{stage: stageNone}
	return 0, false
}

// restOf returns what is left of UseAfter since at.
func restOf(now, at time.Time) time.Duration {
	if at.IsZero() {
		return 0
	}
	return UseAfter - now.Sub(at)
}

// savedFailed counts a failure for the status and says whether to log it.
func (r *Renewer) savedFailed(err error) bool {
	r.mu.Lock()
	r.failures++
	r.lastErr = err
	r.mu.Unlock()
	return r.isNew(err)
}

// isNew says whether err is another one than the last, or the same one after
// an hour, so that each is logged once and not every UseAfter. File names and
// random temporary names do not make an error another one.
func (r *Renewer) isNew(err error) bool {
	text := withoutFileName(err.Error())
	now := r.Clock.Now()
	if text == r.saved.said && now.Before(r.saved.saidAt.Add(time.Hour)) {
		return false
	}
	r.saved.said, r.saved.saidAt = text, now
	return true
}

// The two forms of a file name in an error of the system: a path, and a
// temporary name in the directory of a file.
var (
	errPath = regexp.MustCompile(`(^|[\s:'"(])(?:[A-Za-z]:)?[^\s:'"()]*[\\/][^\s:'"()]*`)
	errTemp = regexp.MustCompile(`(^|[\s:'"(])\.[A-Za-z0-9._-]+-[^\s:'"()]+`)
)

// withoutFileName is the text of an error with its file names left out.
func withoutFileName(text string) string {
	text = errPath.ReplaceAllString(text, "${1}<file>")
	return errTemp.ReplaceAllString(text, "${1}<file>")
}
