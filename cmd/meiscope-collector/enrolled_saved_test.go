package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// TestServiceStartsWithASavedRenewal: on a system where a new file can be lost,
// the service saves a renewed certificate first. After a stop in between it calls
// the core only when the new one is in use, also when the old one has ended.
func TestServiceStartsWithASavedRenewal(t *testing.T) {
	for name, ended := range map[string]bool{"at once": false, "when the old one has ended": true} {
		t.Run(name, func(t *testing.T) {
			clk := clock.NewManual(time.Now().Truncate(time.Second))
			f := newEnrolledFixture(t, clk, 0)
			f.core.EndOld = true
			f.core.SetScopes(corePayload(t, "scope-a", 1, clk.Now()))
			deps := f.deps()
			deps.saveFirst = true
			start := func() *enrolledRuntime {
				rt, err := newEnrolledRuntime(f.getenv, platform.Config{}, quietLog(), deps)
				if err != nil {
					t.Fatal(err)
				}
				return rt
			}
			rt := start()
			clk.Advance(rt.store.RenewAt().Sub(clk.Now()))
			if _, err := rt.renewer.Step(context.Background()); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(f.dir, identity.PendingFile)); err != nil || rt.store.Generation() != 1 {
				t.Fatalf("not saved first: %v", err)
			}
			if ended {
				clk.Advance(rt.store.NotAfter().Sub(clk.Now()))
			}

			rt = start()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- serveWith(ctx, ln, quietLog(), time.Hour, nil, rt, false) }()
			calls := f.core.TotalRequests()
			waitSleepers(t, clk, 1)
			if n := f.core.TotalRequests(); n != calls {
				t.Fatalf("%d calls before the renewal is used", n-calls)
			}
			clk.Advance(enrol.UseAfter)
			waitSleepers(t, clk, 3)
			if rt.isExpired() || rt.store.Generation() != 2 || f.core.Requests(enrol.CertificatePath) != 1 || rt.status().Scopes.Count != 1 {
				t.Fatalf("expired %t, generation %d, %d renewals, scopes %+v", rt.isExpired(), rt.store.Generation(), f.core.Requests(enrol.CertificatePath), rt.status().Scopes)
			}
			old := f.core.SerialsFor(enrol.CertificatePath)[0]
			if got := f.core.SerialsFor(submit.ScopesPath); len(got) != 1 || got[0] == "" || got[0] == old {
				t.Fatalf("scopes were fetched with %v, the old certificate is %s", got, old)
			}
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
	if got := defaultEnrolledDeps().saveFirst; got != (runtime.GOOS == "windows") {
		t.Errorf("saves first on this system: %t", got)
	}
}

// TestSavedRenewalFoundWhileItWaits: the certificate has really ended, and a newer
// one was saved before the last stop, which cannot be read at the start. The
// collector looks for it at each look at the clock, and goes on with it.
func TestSavedRenewalFoundWhileItWaits(t *testing.T) {
	clk := clock.NewManual(time.Now().Truncate(time.Second))
	f := newEnrolledFixture(t, clk, 0)
	f.core.EndOld = true
	f.core.SetScopes(corePayload(t, "scope-a", 1, clk.Now()))
	deps := f.deps()
	deps.saveFirst = true
	start := func() *enrolledRuntime {
		t.Helper()
		rt, err := newEnrolledRuntime(f.getenv, platform.Config{}, quietLog(), deps)
		if err != nil {
			t.Fatal(err)
		}
		return rt
	}
	rt := start()
	clk.Advance(rt.store.RenewAt().Sub(clk.Now()))
	if _, err := rt.renewer.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	clk.Advance(rt.store.NotAfter().Sub(clk.Now()))

	rt = start()
	// Nobody can tell whose renewal it is while the identity cannot be read.
	id, away := filepath.Join(f.dir, "identity.pem"), filepath.Join(f.dir, "away.pem")
	if err := os.Rename(id, away); err != nil {
		t.Fatal(err)
	}
	calls := f.core.TotalRequests()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); rt.run(ctx) }()
	defer func() { cancel(); <-done }()
	// The start waits for it for a while, before it looks at the clock.
	for n := 0; !rt.isExpired(); n++ {
		if n > 1000 {
			t.Fatal("it does not wait for the clock")
		}
		waitSleepers(t, clk, 1)
		clk.Advance(5 * time.Second)
		time.Sleep(time.Millisecond)
	}
	waitSleepers(t, clk, 1)
	if err := os.Rename(away, id); err != nil {
		t.Fatal(err)
	}
	for n := 0; rt.isExpired(); n++ {
		if n > 1000 {
			t.Fatalf("the saved renewal is not used: generation %d", rt.store.Generation())
		}
		waitSleepers(t, clk, 1)
		if c := f.core.TotalRequests(); c != calls {
			t.Fatalf("%d calls before the renewal is used", c-calls)
		}
		clk.Advance(5 * time.Second)
		time.Sleep(time.Millisecond)
	}
	if rt.store.Generation() != 2 || !clk.Now().Before(rt.store.NotAfter()) {
		t.Fatalf("generation %d, certificate until %v, now %v", rt.store.Generation(), rt.store.NotAfter(), clk.Now())
	}
}
