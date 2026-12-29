package enrol_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/statedir"
)

// These tests are about Renewer.SaveFirst, with a core that ends the old
// certificate at the first use of the new one.

type savedRun struct {
	t     *testing.T
	core  *enroltest.Core
	clk   *clock.Fake
	store *identity.Store
	r     *enrol.Renewer
	log   bytes.Buffer
}

func newSavedRun(t *testing.T) *savedRun {
	t.Helper()
	s := &savedRun{t: t, core: enroltest.NewCore(t), clk: clock.NewFake(time.Now().Truncate(time.Second))}
	s.core.EndOld = true
	s.core.SetNow(s.clk.Now)
	s.store, _ = enrolled(t, s.core, s.clk)
	s.restart()
	return s
}

// restart is a new process on what is on the disk.
func (s *savedRun) restart() {
	s.t.Helper()
	store, err := identity.Load(s.store.Dir())
	if err != nil {
		s.t.Fatal(err)
	}
	cl, err := enrol.New(s.core.URL, &http.Client{Timeout: 10 * time.Second, Transport: store.Transport(s.core.Transport())}, "meiscope-collector/test")
	if err != nil {
		s.t.Fatal(err)
	}
	s.store = store
	s.r = &enrol.Renewer{
		Store: store, Client: cl, Clock: s.clk, SaveFirst: true, Log: slog.New(slog.NewTextHandler(&s.log, nil)),
		Jitter: func(d time.Duration) time.Duration { return d },
	}
}

func (s *savedRun) step(want time.Duration) {
	s.t.Helper()
	if got, err := s.r.Step(context.Background()); err != nil || got != want {
		s.t.Fatalf("wait %v, %v; want %v\n%s", got, err, want, s.log.String())
	}
}

// accepted calls the core with the certificate in use.
func (s *savedRun) accepted() {
	s.t.Helper()
	resp, err := (&http.Client{Timeout: 10 * time.Second, Transport: s.store.Transport(s.core.Transport())}).Get(s.core.URL + "/collector/v1/scopes")
	if err != nil {
		s.t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		s.t.Fatalf("the core answers %d", resp.StatusCode)
	}
}

func (s *savedRun) requests(want int) {
	s.t.Helper()
	if n := s.core.Requests(enrol.CertificatePath); n != want {
		s.t.Fatalf("%d renewals asked for, want %d", n, want)
	}
}

func (s *savedRun) saved(want bool) {
	s.t.Helper()
	_, err := os.Stat(filepath.Join(s.store.Dir(), identity.PendingFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) || (err == nil) != want {
		s.t.Fatalf("saved file: %v, want one: %t", err, want)
	}
}

// due moves the clock to the time of the renewal and makes it: it is saved.
func (s *savedRun) due() {
	s.t.Helper()
	s.clk.Advance(s.store.RenewAt().Sub(s.clk.Now()))
	gen := s.store.Generation()
	s.step(enrol.UseAfter)
	s.saved(true)
	if s.store.Generation() != gen {
		s.t.Fatal("used at once")
	}
}

func (s *savedRun) isNew(want bool) {
	s.t.Helper()
	if got := s.store.NotBefore().Add(time.Hour).After(s.clk.Now()); got != want {
		s.t.Fatalf("new certificate in use: %t, want %t\n%s", got, want, s.log.String())
	}
}

func flushFails(t *testing.T, saved, used *error) {
	t.Helper()
	t.Cleanup(enrol.OnFlush(
		func(st *identity.Store) error { return errors.Join(*saved, st.FlushRenewal()) },
		func(st *identity.Store) error { return errors.Join(*used, st.FlushIdentity()) }))
}

var errNotFlushed = fmt.Errorf("%w: in use", fsutil.ErrNotFlushed)

// TestSavedThenUsed: the old certificate is in use until the new one has been on
// the disk for UseAfter; the saved file goes UseAfter later.
func TestSavedThenUsed(t *testing.T) {
	s := newSavedRun(t)
	s.due()
	s.accepted()
	s.clk.Advance(enrol.UseAfter - time.Second)
	s.step(time.Second)
	s.isNew(false)
	s.clk.Advance(time.Second)
	s.step(enrol.UseAfter)
	s.isNew(true)
	s.accepted()
	s.saved(true)
	if st := s.r.Status(); st.Failures != 0 || !st.LastRenewed.Equal(s.clk.Now()) {
		t.Fatalf("%+v", st)
	}
	s.clk.Advance(enrol.UseAfter)
	s.step(s.store.RenewAt().Sub(s.clk.Now()))
	s.saved(false)
	s.requests(1)
	s.due() // and the next one
	s.requests(2)
}

// TestOneStepWithoutSaveFirst: where a name is durable, nothing is saved first
// and a saved file is not looked at.
func TestOneStepWithoutSaveFirst(t *testing.T) {
	s := newSavedRun(t)
	s.r.SaveFirst = false
	s.clk.Advance(s.store.RenewAt().Sub(s.clk.Now()))
	s.step(s.store.RenewAt().Sub(s.store.NotBefore()) - time.Minute)
	s.isNew(true)
	s.saved(false)
	s.accepted()
}

// TestNotUsedWithoutAFlush: without the word of the system that the file is on
// the disk the old certificate stays, for up to 12 hours. The wait begins with
// the first good flush, and there is one request to the core only.
func TestNotUsedWithoutAFlush(t *testing.T) {
	fails, none := errNotFlushed, error(nil)
	t.Run("once", func(t *testing.T) {
		saved := fails
		flushFails(t, &saved, &none)
		s := newSavedRun(t)
		s.due()
		saved = nil
		s.clk.Advance(enrol.UseAfter)
		s.step(enrol.UseAfter)
		s.isNew(false)
		saved = errors.New("disk error") // the second look counts too
		s.clk.Advance(enrol.UseAfter)
		s.step(enrol.UseAfter)
		s.isNew(false)
		if st := s.r.Status(); st.Failures != 2 || !strings.Contains(st.LastError, "disk error") {
			t.Fatalf("%+v", st)
		}
		saved = nil
		s.clk.Advance(enrol.UseAfter)
		s.step(enrol.UseAfter)
		s.isNew(true)
		s.requests(1)
	})
	for name, c := range map[string]struct{ lifetime, until time.Duration }{
		"for 12 hours":                {30 * 24 * time.Hour, 12 * time.Hour},
		"until the old one has ended": {30 * time.Hour, 10 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			flushFails(t, &fails, &none)
			s := &savedRun{t: t, core: enroltest.NewCore(t), clk: clock.NewFake(time.Now().Truncate(time.Second))}
			s.core.EndOld, s.core.Lifetime = true, c.lifetime
			s.core.SetNow(s.clk.Now)
			s.store, _ = enrolled(t, s.core, s.clk)
			s.restart()
			s.due()
			start := s.clk.Now()
			for s.store.Generation() == 1 {
				if s.clk.Now().Sub(start) > 13*time.Hour {
					t.Fatal("never used")
				}
				s.clk.Advance(enrol.UseAfter)
				s.step(enrol.UseAfter)
			}
			if took := s.clk.Now().Sub(start); took < c.until-2*time.Minute || took > c.until+2*time.Minute {
				t.Fatalf("used after %v", took)
			}
			s.accepted()
			s.requests(1)
			hours := int(c.until / time.Hour)
			if n := strings.Count(s.log.String(), "is not used; trying again"); n < hours-1 || n > hours+1 || !strings.Contains(s.log.String(), "did not confirm") {
				t.Fatalf("%d warnings in %v, want about one an hour: %s", n, c.until, s.log.String())
			}
		})
	}
}

// TestSavedFileStaysUntilTheIdentityIsFlushed: and it never stands in the way of
// the next renewal.
func TestSavedFileStaysUntilTheIdentityIsFlushed(t *testing.T) {
	used, none := errNotFlushed, error(nil)
	flushFails(t, &none, &used)
	s := newSavedRun(t)
	s.due()
	s.clk.Advance(enrol.UseAfter)
	s.step(enrol.UseAfter)
	for range 3 {
		s.clk.Advance(enrol.UseAfter)
		s.step(enrol.UseAfter)
		s.saved(true)
	}
	s.isNew(true)
	s.due()
	s.requests(2)
	used = nil
	s.clk.Advance(enrol.UseAfter)
	s.step(enrol.UseAfter)
	s.isNew(true)
	s.clk.Advance(enrol.UseAfter)
	s.step(s.store.RenewAt().Sub(s.clk.Now()))
	s.saved(false)
}

// TestRestartWithASavedRenewal: a new process cannot know whether the new
// certificate was used. It waits UseAfter without a call, whatever the clock
// says, and then uses it.
func TestRestartWithASavedRenewal(t *testing.T) {
	for name, move := range map[string]time.Duration{"at once": 0, "a day later": 24 * time.Hour, "a day earlier": -24 * time.Hour} {
		t.Run(name, func(t *testing.T) {
			s := newSavedRun(t)
			s.due()
			s.clk.Advance(move)
			s.restart()
			before := s.core.TotalRequests()
			s.r.Settle(context.Background())
			if got := s.clk.Sleeps(); len(got) != 1 || got[0] != enrol.UseAfter || s.core.TotalRequests() != before || s.store.Generation() != 2 {
				t.Fatalf("slept %v, %d calls, generation %d", got, s.core.TotalRequests()-before, s.store.Generation())
			}
			s.step(enrol.UseAfter)
			s.requests(1)
			if move == 0 {
				s.accepted()
			}
		})
	}
	t.Run("nothing saved", func(t *testing.T) {
		s := newSavedRun(t)
		s.r.Settle(context.Background())
		if len(s.clk.Sleeps()) != 0 {
			t.Fatalf("slept %v", s.clk.Sleeps())
		}
	})
	t.Run("used before", func(t *testing.T) {
		s := newSavedRun(t)
		s.due()
		s.clk.Advance(enrol.UseAfter)
		s.step(enrol.UseAfter)
		s.accepted()
		s.restart()
		s.r.Settle(context.Background())
		if len(s.clk.Sleeps()) != 0 {
			t.Fatalf("slept %v", s.clk.Sleeps())
		}
		s.accepted()
		s.clk.Advance(enrol.UseAfter)
		s.step(s.store.RenewAt().Sub(s.clk.Now()))
		s.saved(false)
		s.requests(1)
	})
	t.Run("not flushed", func(t *testing.T) { // never waits longer
		saved, none := errNotFlushed, error(nil)
		flushFails(t, &saved, &none)
		s := newSavedRun(t)
		s.due()
		s.restart()
		s.r.Settle(context.Background())
		if got := s.clk.Sleeps(); len(got) != 1 || got[0] != enrol.UseAfter {
			t.Fatalf("slept %v", got)
		}
		s.isNew(false)
	})
}

// TestClockSetWhileARenewalWaits: with a clock that does not count on, a jump
// makes no wait longer than it was.
func TestClockSetWhileARenewalWaits(t *testing.T) {
	for _, move := range []time.Duration{24 * time.Hour, -24 * time.Hour} {
		s := newSavedRun(t)
		s.due()
		s.clk.Advance(move)
		for i := 0; s.store.Generation() == 1; i++ {
			if i > 2 {
				t.Fatalf("moved by %v: not used", move)
			}
			wait, err := s.r.Step(context.Background())
			if err != nil || wait > enrol.UseAfter {
				t.Fatalf("moved by %v: %v, %v", move, wait, err)
			}
			s.clk.Advance(wait)
		}
		s.requests(1)
	}
}

// TestOldCertificateEndsWhileTheNewOneWaits: the collector does not stop, and
// asks for no second one. When the new one has ended as well, it stops.
func TestOldCertificateEndsWhileTheNewOneWaits(t *testing.T) {
	s := newSavedRun(t)
	s.due()
	s.clk.Advance(s.store.NotAfter().Sub(s.clk.Now()))
	s.restart()
	s.step(enrol.UseAfter)
	s.clk.Advance(enrol.UseAfter)
	s.step(enrol.UseAfter)
	s.accepted()
	s.requests(1)

	s = newSavedRun(t)
	s.due()
	s.clk.Advance(100 * 24 * time.Hour)
	s.restart()
	if _, err := s.r.Step(context.Background()); !errors.Is(err, enrol.ErrExpired) {
		t.Fatal(err)
	}
	s.requests(1)
}

// TestSavedRenewalThatCannotBeUsed: a damaged file is set aside and the old
// certificate renews again; while the identity cannot be read nothing is decided
// and nothing is asked for; a lock of another process is waited for.
func TestSavedRenewalThatCannotBeUsed(t *testing.T) {
	t.Run("damaged", func(t *testing.T) {
		s := newSavedRun(t)
		s.due()
		if err := os.WriteFile(filepath.Join(s.store.Dir(), identity.PendingFile), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		s.restart()
		s.step(enrol.UseAfter)
		s.requests(2)
		s.saved(true)
		if !strings.Contains(s.log.String(), "enrol it again") {
			t.Fatal(s.log.String())
		}
	})
	t.Run("identity not readable", func(t *testing.T) {
		s := newSavedRun(t)
		s.due()
		s.restart()
		at := filepath.Join(s.store.Dir(), "identity.pem")
		if err := os.Rename(at, at+".aside"); err != nil {
			t.Fatal(err)
		}
		for range 3 {
			s.step(enrol.UseAfter)
			s.clk.Advance(enrol.UseAfter)
		}
		s.requests(1)
		s.saved(true)
		if n := strings.Count(s.log.String(), "cannot tell whether"); n != 1 {
			t.Fatalf("%d warnings", n)
		}
		if err := os.Rename(at+".aside", at); err != nil {
			t.Fatal(err)
		}
		s.step(enrol.UseAfter)
		s.clk.Advance(enrol.UseAfter)
		s.step(enrol.UseAfter)
		s.isNew(true)
		s.requests(1)
	})
	t.Run("another process has the lock", func(t *testing.T) {
		s := newSavedRun(t)
		s.due()
		d, err := statedir.Open(s.store.Dir())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = d.Close() }()
		// One that comes after the identity's refuses it at once.
		lock, err := d.Lock(context.Background(), statedir.CredentialsLock, statedir.Exclusive, 0)
		if err != nil {
			t.Fatal(err)
		}
		s.clk.Advance(enrol.UseAfter)
		s.step(enrol.UseAfter)
		s.isNew(false)
		if err := lock.Unlock(); err != nil {
			t.Fatal(err)
		}
		s.clk.Advance(enrol.UseAfter)
		s.step(enrol.UseAfter)
		s.isNew(true)
		s.accepted()
	})
}

// TestSavedRenewalWarningTextWithoutTheFileName: a failure whose message holds
// a random temporary file name is the same warning; it is logged once, again an
// hour later, and a different failure is logged at once.
func TestSavedRenewalWarningTextWithoutTheFileName(t *testing.T) {
	s := newSavedRun(t)
	fail, calls, what := false, 0, ""
	ran := enrol.OnFlush(
		func(st *identity.Store) error {
			if !fail {
				return st.FlushRenewal()
			}
			calls++
			if what != "" {
				return errors.New(what)
			}
			return fmt.Errorf("write renewal.pending: openat .renewal.pending-%d: permission denied", calls)
		},
		func(st *identity.Store) error { return st.FlushIdentity() })
	defer ran()
	s.due()
	const warning = "is not used; trying again"
	fail = true
	s.clk.Advance(enrol.UseAfter)
	s.step(enrol.UseAfter)
	if n := strings.Count(s.log.String(), warning); n != 1 {
		t.Fatalf("%d warnings after the first failure, want 1:\n%s", n, s.log.String())
	}
	first := s.clk.Now()
	s.clk.Advance(enrol.UseAfter)
	s.step(enrol.UseAfter)
	if n := strings.Count(s.log.String(), warning); n != 1 {
		t.Fatalf("%d warnings for the same failure with another temporary file name, want 1:\n%s", n, s.log.String())
	}
	s.clk.Advance(first.Add(59 * time.Minute).Sub(s.clk.Now()))
	s.step(enrol.UseAfter)
	if n := strings.Count(s.log.String(), warning); n != 1 {
		t.Fatalf("%d warnings 59 minutes after the first, want 1:\n%s", n, s.log.String())
	}
	s.clk.Advance(first.Add(time.Hour).Sub(s.clk.Now()))
	s.step(enrol.UseAfter)
	if n := strings.Count(s.log.String(), warning); n != 2 {
		t.Fatalf("%d warnings an hour after the first, want 2:\n%s", n, s.log.String())
	}
	what = "disk full"
	s.clk.Advance(enrol.UseAfter)
	s.step(enrol.UseAfter)
	if n := strings.Count(s.log.String(), warning); n != 3 {
		t.Fatalf("%d warnings after a different failure, want 3:\n%s", n, s.log.String())
	}
}

// TestSavedRenewalStatusKeepsTheLastError: after a failure and then a success,
// the status shows the success and still the error text of the last failure,
// through the same error text hook.
func TestSavedRenewalStatusKeepsTheLastError(t *testing.T) {
	s := newSavedRun(t)
	s.r.ErrorText = func(err error) string { return "shown: " + err.Error() }
	var fail error
	ran := enrol.OnFlush(
		func(st *identity.Store) error { return errors.Join(fail, st.FlushRenewal()) },
		func(st *identity.Store) error { return st.FlushIdentity() })
	defer ran()
	s.due()
	fail = errors.New("disk error before use")
	s.clk.Advance(enrol.UseAfter)
	s.step(enrol.UseAfter)
	if st := s.r.Status(); st.Failures != 1 || st.LastError != "shown: disk error before use" {
		t.Fatalf("after the failure: %+v", st)
	}
	fail = nil
	s.clk.Advance(enrol.UseAfter)
	s.step(enrol.UseAfter)
	st := s.r.Status()
	if st.Failures != 0 || st.LastRenewed.IsZero() || st.LastError != "shown: disk error before use" {
		t.Fatalf("after the success: %+v", st)
	}
}

// TestTimesOfASavedRenewal: other tests use the constant, so only this one
// notices another value.
func TestTimesOfASavedRenewal(t *testing.T) {
	if enrol.UseAfter != 30*time.Second {
		t.Errorf("a saved renewal is used after %v", enrol.UseAfter)
	}
}

// TestSlowFlush: UseAfter counts from the word of the system that the file is on
// the disk, not from the question.
func TestSlowFlush(t *testing.T) {
	const slow = 20 * time.Second
	s := newSavedRun(t)
	var said time.Time
	t.Cleanup(enrol.OnFlush(
		func(st *identity.Store) error { s.clk.Advance(slow); said = s.clk.Now(); return st.FlushRenewal() },
		func(st *identity.Store) error { s.clk.Advance(slow); said = s.clk.Now(); return st.FlushIdentity() }))
	s.due()
	first := said
	s.clk.Advance(enrol.UseAfter - time.Second)
	s.step(time.Second)
	s.isNew(false)
	s.clk.Advance(time.Second)
	s.step(enrol.UseAfter)
	s.isNew(true)
	if got := s.r.Status().LastRenewed.Sub(first); got < enrol.UseAfter {
		t.Fatalf("used %v after the first flush had ended", got)
	}
	s.clk.Advance(enrol.UseAfter - time.Second)
	s.step(time.Second)
	s.saved(true)
	s.clk.Advance(time.Second)
	if _, err := s.r.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.saved(false)
}

// TestRestartsDoNotKeepARenewalWaiting: the core ends the old certificate a day
// after the renewal. A service that starts again every 11 hours, on a system that
// never confirms a flush, uses the new one before.
func TestRestartsDoNotKeepARenewalWaiting(t *testing.T) {
	fails := errNotFlushed
	flushFails(t, &fails, &fails)
	s := newSavedRun(t)
	s.due()
	start, renewals := s.clk.Now(), s.core.Requests(enrol.CertificatePath)
	for s.store.Generation() == 1 {
		s.clk.Advance(11 * time.Hour)
		if s.clk.Now().Sub(start) > 23*time.Hour {
			t.Fatal("not used after 23 hours")
		}
		s.restart()
		s.r.Settle(context.Background())
	}
	if s.clk.Now().Sub(start) < 12*time.Hour {
		t.Fatal("used too early")
	}
	s.accepted()
	s.requests(renewals)
}

// TestClockSetBackWithoutAFlush: the 12 hours do not get longer either.
func TestClockSetBackWithoutAFlush(t *testing.T) {
	fails := errNotFlushed
	flushFails(t, &fails, &fails)
	s := newSavedRun(t)
	s.due()
	s.clk.Advance(-24 * time.Hour)
	start := s.clk.Now()
	for s.store.Generation() == 1 {
		if s.clk.Now().Sub(start) > 13*time.Hour {
			t.Fatal("not used after 13 hours")
		}
		s.step(enrol.UseAfter)
		s.clk.Advance(enrol.UseAfter)
	}
}

// TestStartWhileTheSavedFileCannotBeRead: the core is not called meanwhile, for
// UseAfter at most. When the file can be read in time, the renewal is looked at.
func TestStartWhileTheSavedFileCannotBeRead(t *testing.T) {
	for _, readable := range []bool{false, true} {
		t.Run(fmt.Sprintf("readable later %t", readable), func(t *testing.T) {
			s := newSavedRun(t)
			s.due()
			s.restart()
			at := filepath.Join(s.store.Dir(), "identity.pem")
			if err := os.Rename(at, at+".aside"); err != nil {
				t.Fatal(err)
			}
			start, calls := s.clk.Now(), s.core.TotalRequests()
			s.r.Clock = afterSleeps{s.clk, func() {
				if readable && len(s.clk.Sleeps()) == 2 {
					if err := os.Rename(at+".aside", at); err != nil {
						t.Error(err)
					}
				}
			}}
			s.r.Settle(context.Background())
			if got := s.clk.Now().Sub(start); got != enrol.UseAfter || s.core.TotalRequests() != calls {
				t.Fatalf("waited %v, %d calls", got, s.core.TotalRequests()-calls)
			}
			if readable != strings.Contains(s.log.String(), "was saved before the last stop") {
				t.Fatal(s.log.String())
			}
			s.saved(true)
			s.requests(1)
		})
	}
}

// afterSleeps calls do after each sleep.
type afterSleeps struct {
	*clock.Fake
	do func()
}

func (a afterSleeps) Sleep(ctx context.Context, d time.Duration) error {
	err := a.Fake.Sleep(ctx, d)
	a.do()
	return err
}
