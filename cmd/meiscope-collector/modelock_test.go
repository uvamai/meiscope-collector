package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/statedir/lockelsewhere"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// errWorking ends a command of collecting where its work begins.
var errWorking = errors.New("the command is at work")

// collecting returns every command, besides run, that reads or sends
// observations. Each calls look when it begins its work and then ends with
// errWorking.
func collecting(t *testing.T, state string, look func()) map[string]func(context.Context) error {
	t.Helper()
	return collectingWith(t, map[string]string{envStateDir: state}, look)
}

// collectingWith is collecting with other settings too.
func collectingWith(t *testing.T, env map[string]string, look func()) map[string]func(context.Context) error {
	t.Helper()
	creds := func(func(string) string) (credential.Source, error) {
		look()
		return nil, errWorking
	}
	env["MEISCOPE_CT_DOMAINS"] = "owned.example"
	getenv := envOf(env)
	config := writeConfig(t)
	ad, ct := adapterTestDeps(nil), testDeps(nil)
	ad.creds, ct.creds = creds, creds
	return map[string]func(context.Context) error{
		"adapter run": func(ctx context.Context) error {
			return adapterCmd(ctx, []string{"run", "--config", config}, io.Discard, io.Discard, getenv, ad)
		},
		"ct-poll": func(ctx context.Context) error { return ctPollCmd(ctx, nil, io.Discard, io.Discard, getenv, ct) },
		"ct-baseline": func(ctx context.Context) error {
			return ctBaselineCmd(ctx, []string{"--domain", "owned.example"}, io.Discard, io.Discard, getenv, ct)
		},
		"receiver run": func(ctx context.Context) error {
			return receiverCmd(ctx, []string{"run"}, io.Discard, getenv, ad)
		},
	}
}

// onlyLocks fails unless the lock files in dir are exactly these.
func onlyLocks(t *testing.T, dir string, want ...string) {
	t.Helper()
	var got []string
	for _, name := range statedir.LockFiles() {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			got = append(got, name)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("lock files %q, want %q", got, want)
	}
}

// startRun starts the run command and returns when it serves. stop ends it and
// returns its error.
func startRun(t *testing.T, env map[string]string) (log *logBuffer, stop func() error) {
	t.Helper()
	return startRunTo(t, env, io.Discard)
}

// startRunTo is startRun with the standard output of the command.
func startRunTo(t *testing.T, env map[string]string, stdout io.Writer) (log *logBuffer, stop func() error) {
	t.Helper()
	log = &logBuffer{}
	env["MEISCOPE_HEALTH_ADDR"], env["MEISCOPE_LOG_FORMAT"] = "127.0.0.1:0", "json"
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runCmd(ctx, nil, stdout, log, envOf(env)) }()
	stop = sync.OnceValue(func() error {
		cancel()
		select {
		case err := <-done:
			return err
		case <-time.After(30 * time.Second):
			return errors.New("run did not stop")
		}
	})
	t.Cleanup(func() { _ = stop() })
	eventually(t, "run serves", func() bool {
		select {
		case err := <-done:
			t.Fatalf("run ended: %v", err)
		default:
		}
		return log.count(t, "INFO", "collector started") == 1
	})
	return log, stop
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(30 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("waited in vain: %s", what)
		}
	}
}

// TestCollectingCommandsShareTheLock: a collecting command works beside the
// service and other commands, keeps a change of the setup out while it works,
// and leaves nothing locked.
func TestCollectingCommandsShareTheLock(t *testing.T) {
	f := newEnrolledFixture(t, clock.System{}, 0)
	for name := range collecting(t, f.dir, nil) {
		release := lockelsewhere.Hold(t, f.dir, statedir.PrivacyLock, statedir.Shared)
		worked := false
		cmd := collecting(t, f.dir, func() {
			worked = true
			release()
			if lockelsewhere.Free(t, f.dir, statedir.PrivacyLock) {
				t.Errorf("%s works without the lock", name)
			}
		})[name]
		if err := cmd(context.Background()); !errors.Is(err, errWorking) || !worked {
			t.Errorf("%s beside another: %v", name, err)
		}
		if !lockelsewhere.Free(t, f.dir, statedir.PrivacyLock) {
			t.Errorf("%s left the lock behind", name)
		}
	}
	onlyLocks(t, f.dir, statedir.PrivacyLock, statedir.IdentityLock)
}

// TestCollectingCommandsWaitForAChange: while another command changes the
// setup nothing is collected on an enrolled host. A host that is not enrolled
// has no setup to change.
func TestCollectingCommandsWaitForAChange(t *testing.T) {
	t.Parallel()
	enrolled := newEnrolledFixture(t, clock.System{}, 0).dir
	not := t.TempDir()
	for _, dir := range []string{enrolled, not} {
		lockelsewhere.Hold(t, dir, statedir.PrivacyLock, statedir.Exclusive)
	}
	var wg sync.WaitGroup
	for name, cmd := range collecting(t, enrolled, func() { t.Error("a command works during a change") }) {
		wg.Go(func() {
			if err := cmd(context.Background()); !errors.Is(err, statedir.ErrLocked) || !strings.Contains(err.Error(), "run this one again") {
				t.Errorf("%s: %v", name, err)
			}
		})
	}
	for name, cmd := range collecting(t, not, func() {}) {
		wg.Go(func() {
			if err := cmd(context.Background()); !errors.Is(err, errWorking) {
				t.Errorf("%s on a host that is not enrolled: %v", name, err)
			}
		})
	}
	wg.Wait()
}

// TestAnEnrolmentThatEndsMeanwhile: a command that saw no identity, and so
// holds no lock, does not go on as an enrolled collector when an enrolment
// ends a moment later, also one that held the lock for as long as the command
// waited.
func TestAnEnrolmentThatEndsMeanwhile(t *testing.T) {
	t.Parallel()
	f := newSubmitFixture(t)
	cs, _ := fakeCTServices(t)
	f.core.Submit.SetDomains("owned.example")
	for name, slow := range map[string]bool{"adapter run": false, "adapter run, slow": true, "ct-poll": false, "ct-poll, slow": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			state := filepath.Join(t.TempDir(), "state")
			if err := os.Mkdir(state, 0o700); err != nil {
				t.Fatal(err)
			}
			release := func() {}
			if slow {
				release = lockelsewhere.Hold(t, state, statedir.PrivacyLock, statedir.Exclusive)
			}
			creds := func(func(string) string) (credential.Source, error) {
				err := copyIdentity(f.dir, state)
				release()
				return staticCreds{}, err
			}
			env := f.adapterEnv(map[string]string{
				envStateDir: state, "MEISCOPE_CT_CERTSPOTTER_URL": cs.URL, "MEISCOPE_CT_CRTSH_FALLBACK": "false",
			})
			before := f.core.TotalRequests()
			var err error
			if strings.HasPrefix(name, "ct") {
				deps := testDeps(f.core.Client())
				deps.creds = creds
				err = ctPollCmd(context.Background(), nil, io.Discard, io.Discard, env, deps)
			} else {
				deps := adapterTestDeps(nil)
				deps.creds = creds
				err = adapterCmd(context.Background(), []string{"run", "--config", writeConfig(t)}, io.Discard, io.Discard, env, deps)
			}
			if err == nil || !strings.Contains(err.Error(), "run the command again") {
				t.Errorf("%v", err)
			}
			if n := f.core.TotalRequests() - before; n != 0 {
				t.Errorf("%d requests to the core", n)
			}
		})
	}
}

// TestCollectingCommandsGoOnAfterAShortChange: a change that ends in time only
// delays a command.
func TestCollectingCommandsGoOnAfterAShortChange(t *testing.T) {
	f := newEnrolledFixture(t, clock.System{}, 0)
	release := lockelsewhere.Hold(t, f.dir, statedir.PrivacyLock, statedir.Exclusive)
	time.AfterFunc(500*time.Millisecond, release)
	for name, cmd := range collecting(t, f.dir, func() {}) {
		if err := cmd(context.Background()); !errors.Is(err, errWorking) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestCollectingCommandsAndTheStateDirectory: without a state directory a
// command works as before and makes none. One that is there and cannot be read
// may hold a setup that changes what is sent, so the command stops, also when
// it would send nothing.
func TestCollectingCommandsAndTheStateDirectory(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "state")
	for name, cmd := range collecting(t, missing, func() {}) {
		if err := cmd(context.Background()); !errors.Is(err, errWorking) {
			t.Errorf("%s without a state directory: %v", name, err)
		}
	}
	if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a state directory was made: %v", err)
	}

	unreadable := []string{filepath.Join(t.TempDir(), "state\x00dir")}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		closed := newEnrolledFixture(t, clock.System{}, 0).dir
		if err := os.Chmod(closed, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(closed, 0o700) }) //nolint:gosec // a directory needs x
		unreadable = append(unreadable, closed)
	}
	for _, dir := range unreadable {
		for name, cmd := range collecting(t, dir, func() { t.Error("a command works although nobody can tell the setup") }) {
			if err := cmd(context.Background()); err == nil || strings.Contains(err.Error(), dir) || !strings.Contains(err.Error(), "the state directory could not be read") {
				t.Errorf("%s with %q: %v", name, dir, err)
			}
		}
	}
}

// TestRunKeepsTheLock: the service holds the lock while it runs, beside
// commands that collect, and takes none that comes after the identity's.
func TestRunKeepsTheLock(t *testing.T) {
	f := newEnrolledFixture(t, clock.System{}, 0)
	log, stop := startRun(t, f.env)
	eventually(t, "scopes are fetched", func() bool { return f.core.Requests(submit.ScopesPath) > 0 })
	if lockelsewhere.Free(t, f.dir, statedir.PrivacyLock) {
		t.Error("run works without the lock")
	}
	lockelsewhere.Hold(t, f.dir, statedir.PrivacyLock, statedir.Shared)()
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if !lockelsewhere.Free(t, f.dir, statedir.PrivacyLock) {
		t.Error("run left the lock behind")
	}
	if n := log.count(t, "ERROR", modeLockMessage); n != 0 {
		t.Errorf("the lock was reported missing %d times", n)
	}
	onlyLocks(t, f.dir, statedir.PrivacyLock, statedir.IdentityLock)
}

// TestRunStartsWithoutTheLock: a lock that stays taken does not keep the
// service from starting, so its certificate is still renewed. A lock that it
// gets later is given back at the end like any other.
func TestRunStartsWithoutTheLock(t *testing.T) {
	was := modeRetry
	modeRetry = 100 * time.Millisecond
	t.Cleanup(func() { modeRetry = was })
	f := newEnrolledFixture(t, clock.System{}, 0)
	release := lockelsewhere.Hold(t, f.dir, statedir.PrivacyLock, statedir.Exclusive)
	before := f.core.TotalRequests()
	log, stop := startRun(t, f.env)
	eventually(t, "the missing lock is reported", func() bool { return log.count(t, "ERROR", modeLockMessage) == 1 })
	if n := f.core.TotalRequests(); n != before {
		t.Errorf("%d requests without the lock", n-before)
	}
	release()
	eventually(t, "the work starts", func() bool { return f.core.Requests(submit.ScopesPath) > 0 })
	if lockelsewhere.Free(t, f.dir, statedir.PrivacyLock) {
		t.Error("run works without the lock")
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if !lockelsewhere.Free(t, f.dir, statedir.PrivacyLock) {
		t.Error("run left the lock behind")
	}
}

// TestEnrolBesideAServiceThatIsNotEnrolled: a service that was started before
// enrol holds no lock, so it need not be stopped.
func TestEnrolBesideAServiceThatIsNotEnrolled(t *testing.T) {
	core, tmp := enroltest.NewCore(t), t.TempDir()
	state := filepath.Join(tmp, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	startRun(t, map[string]string{envStateDir: state})
	if _, _, err := runEnrol(t, enrolEnv(core, tmp), "", "--token", "mse1_beside"); err != nil {
		t.Fatal(err)
	}
}

// TestEnrolWhileTheServiceRuns: enrol beside a holder of the lock changes
// nothing and does not spend the code.
func TestEnrolWhileTheServiceRuns(t *testing.T) {
	t.Parallel()
	core, tmp := enroltest.NewCore(t), t.TempDir()
	state := filepath.Join(tmp, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	release := lockelsewhere.Hold(t, state, statedir.PrivacyLock, statedir.Shared)
	getenv := enrolEnv(core, tmp)
	_, _, err := runEnrol(t, getenv, "", "--token", "mse1_running")
	if !errors.Is(err, statedir.ErrLocked) || !strings.Contains(err.Error(), "stop the service first") || core.TotalRequests() != 0 {
		t.Fatalf("%v, %d requests", err, core.TotalRequests())
	}
	release()
	if _, _, err := runEnrol(t, getenv, "", "--token", "mse1_running"); err != nil {
		t.Fatalf("afterwards: %v", err)
	}
}

// TestEnrolLooksAgainAfterItWaited: another enrol ended while this one waited
// for its lock. Its identity stays, and the code of this one is not spent.
func TestEnrolLooksAgainAfterItWaited(t *testing.T) {
	t.Parallel()
	first := newEnrolledFixture(t, clock.System{}, 0)
	core, tmp := enroltest.NewCore(t), t.TempDir()
	state := filepath.Join(tmp, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	release := lockelsewhere.Hold(t, state, statedir.PrivacyLock, statedir.Exclusive)
	copied := make(chan error, 1)
	go func() {
		// Later than the first look of enrol, long before it gives up.
		time.Sleep(3 * time.Second)
		copied <- copyIdentity(first.dir, state)
		release()
	}()
	_, _, err := runEnrol(t, enrolEnv(core, tmp), "", "--token", "mse1_second")
	if cerr := <-copied; cerr != nil {
		t.Fatal(cerr)
	}
	if err == nil || !strings.Contains(err.Error(), "already enrolled") || core.TotalRequests() != 0 {
		t.Fatalf("%v, %d requests", err, core.TotalRequests())
	}
	if s, err := identity.Load(state); err != nil || s.CoreURL() != first.core.URL {
		t.Fatalf("the identity of the first enrol: %v", err)
	}
}

func copyIdentity(from, to string) error {
	entries, err := os.ReadDir(from)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".lock") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(from, e.Name())) //nolint:gosec // a directory of the test
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(to, e.Name()), b, 0o600); err != nil { //nolint:gosec // as above
			return err
		}
	}
	return nil
}

// lockedRuntime is an enrolled runtime on a manual clock with CT polling.
func lockedRuntime(t *testing.T) (*enrolledFixture, *clock.Manual, *enrolledRuntime, *logBuffer) {
	t.Helper()
	clk := clock.NewManual(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	cs, _ := fakeCTServices(t)
	f.env[envCTInterval] = "1h"
	f.env["MEISCOPE_CT_CERTSPOTTER_URL"], f.env["MEISCOPE_CT_CRTSH_FALLBACK"] = cs.URL, "false"
	f.core.Submit.SetDomains("owned.example")
	f.core.SetScopes(corePayload(t, "scope-a", 1, clk.Now()))
	log := &logBuffer{}
	rt, err := newEnrolledRuntime(f.getenv, platform.Config{}, slog.New(slog.NewJSONHandler(log, nil)), f.deps())
	if err != nil {
		t.Fatal(err)
	}
	return f, clk, rt, log
}

// runUntilTheEnd runs rt until the test ends.
func runUntilTheEnd(t *testing.T, rt *enrolledRuntime) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); rt.run(ctx) }()
	t.Cleanup(func() { cancel(); <-done; giveBack(rt.mode) })
}

// TestTheServiceWithoutTheLock: the service only renews its certificate, says
// so once in the log and at /status, and starts its work when the lock is
// free.
func TestTheServiceWithoutTheLock(t *testing.T) {
	f, clk, rt, log := lockedRuntime(t)
	release := lockelsewhere.Hold(t, f.dir, statedir.PrivacyLock, statedir.Exclusive)
	runUntilTheEnd(t, rt)
	waitSleepers(t, clk, 2) // the renewer and the wait for the lock
	clk.Advance(modeRetry)
	waitSleepers(t, clk, 2)
	clk.Advance(rt.store.RenewAt().Sub(clk.Now()))
	waitSleepers(t, clk, 2)
	if f.core.Requests(enrol.CertificatePath) != 1 || rt.renewer.Status().LastRenewed.IsZero() {
		t.Errorf("not renewed without the lock: %+v", rt.renewer.Status())
	}
	if n := f.core.Requests(submit.ScopesPath) + f.core.Requests(submit.OwnedDomainsPath) + f.core.Requests(submit.ObservationsPath); n != 0 {
		t.Errorf("%d other requests without the lock", n)
	}
	if st := rt.status(); st.Blocked != "state_directory_locked" || st.Certificate.State != "valid" || st.Scopes.Count != 0 {
		t.Errorf("status %+v", st)
	}
	if n := log.count(t, "ERROR", modeLockMessage); n != 1 {
		t.Errorf("reported %d times", n)
	}

	release()
	clk.Advance(modeRetry)
	waitSleepers(t, clk, 4) // the renewer, the scopes, CT and the health report
	if f.core.Requests(submit.ScopesPath) != 1 || f.core.Requests(submit.OwnedDomainsPath) != 1 {
		t.Error("the work did not start with the lock")
	}
	if st := rt.status(); st.Blocked != "" || st.Scopes.Count != 1 {
		t.Errorf("status %+v", st)
	}
	if lockelsewhere.Free(t, f.dir, statedir.PrivacyLock) {
		t.Error("the service works without the lock")
	}
	onlyLocks(t, f.dir, statedir.PrivacyLock, statedir.IdentityLock)
}

// TestTheLockDuringARenewal: while the service writes a renewed certificate it
// cannot take the lock, because of the order. That is over in a moment, so it
// does not wait a minute.
func TestTheLockDuringARenewal(t *testing.T) {
	f, clk, rt, log := lockedRuntime(t)
	d, err := statedir.Open(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	renewal, err := d.Lock(context.Background(), statedir.IdentityLock, statedir.Exclusive, 0)
	if err != nil {
		t.Fatal(err)
	}
	runUntilTheEnd(t, rt)
	waitSleepers(t, clk, 2)
	if rt.hasMode() {
		t.Fatal("taken in the wrong order")
	}
	if err := renewal.Unlock(); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Second)
	waitSleepers(t, clk, 4)
	if !rt.hasMode() || f.core.Requests(submit.ScopesPath) != 1 {
		t.Error("not tried again after a second")
	}
	if n := log.count(t, "ERROR", modeLockMessage); n != 0 {
		t.Errorf("reported as an error %d times", n)
	}
}
