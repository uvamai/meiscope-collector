package enrol_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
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

func reservePath(store *identity.Store) string {
	return filepath.Join(store.Dir(), enrol.RenewalReserveFile)
}

// TestRenewerReserve: the renewer makes the reserve file in the state
// directory when it starts, a renewal with a missing reserve still succeeds
// and writes it again, and a missing reserve is restored at a later step.
func TestRenewerReserve(t *testing.T) {
	core := enroltest.NewCore(t)
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	core.SetNow(clk.Now)
	store, r := enrolled(t, core, clk)
	ctx := context.Background()

	// No reserve before the renewer starts.
	if _, err := os.Stat(reservePath(store)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("reserve before the first step: %v", err)
	}

	// The first step, before any renewal is due, makes the reserve.
	if _, err := r.Step(ctx); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(reservePath(store))
	if err != nil || fi.Size() != fsutil.ReserveSize {
		t.Fatalf("reserve after the first step: %v, %d bytes", err, fi.Size())
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("reserve mode %v", fi.Mode())
	}

	// A renewal with a missing reserve still succeeds and writes it again.
	if err := os.Remove(reservePath(store)); err != nil {
		t.Fatal(err)
	}
	clk.Advance(store.RenewAt().Sub(clk.Now()))
	if _, err := r.Step(ctx); err != nil {
		t.Fatalf("renewal without a reserve: %v", err)
	}
	if _, err := os.Stat(reservePath(store)); err != nil {
		t.Fatalf("the reserve was not written again: %v", err)
	}
}

// TestRenewerReserveRestoredAfterAFailedReplace: when Replace refuses the
// renewal, the present identity stays in use and the reserve is written again.
func TestRenewerReserveRestoredAfterAFailedReplace(t *testing.T) {
	core := enroltest.NewCore(t)
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	core.SetNow(clk.Now)
	store, r := enrolled(t, core, clk)
	ctx := context.Background()

	clk.Advance(store.RenewAt().Sub(clk.Now()))
	if _, err := r.Step(ctx); err != nil {
		t.Fatal(err)
	}

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	attacker := identity.ScopeSigningKey{KeyID: "attacker-1", PublicKey: base64.StdEncoding.EncodeToString(pub)}
	core.SetIssuedScopeKeys(attacker)
	oldNotAfter := store.NotAfter()
	clk.Advance(store.RenewAt().Sub(clk.Now()))
	if _, err := r.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if !store.NotAfter().Equal(oldNotAfter) {
		t.Fatal("the present identity was replaced")
	}
	if fi, err := os.Stat(reservePath(store)); err != nil || fi.Size() != fsutil.ReserveSize {
		t.Fatalf("reserve after a failed renewal: %v, %d bytes", err, fi.Size())
	}
}

// TestRenewalReserveIsGoneDuringReplace: the reserve is removed directly before
// Replace runs and written again after. Replace is held on the identity lock so
// the test can look at the state directory in between.
func TestRenewalReserveIsGoneDuringReplace(t *testing.T) {
	core := enroltest.NewCore(t)
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	core.SetNow(clk.Now)
	store, r := enrolled(t, core, clk)
	ctx := context.Background()

	// Make the reserve with the first step.
	if _, err := r.Step(ctx); err != nil {
		t.Fatal(err)
	}

	// Hold the identity lock so Replace waits, and renew meanwhile.
	dir, err := statedir.Open(store.Dir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()
	lock, err := dir.Lock(ctx, identity.LockFile, statedir.Exclusive, 0)
	if err != nil {
		t.Fatal(err)
	}

	clk.Advance(store.RenewAt().Sub(clk.Now()))
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = r.Step(ctx)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(reservePath(store)); errors.Is(err, fs.ErrNotExist) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the reserve was not removed while Replace ran")
		}
		time.Sleep(time.Millisecond)
	}

	if err := lock.Unlock(); err != nil {
		t.Fatal(err)
	}
	<-done

	if _, err := os.Stat(reservePath(store)); err != nil {
		t.Fatalf("the reserve is not back: %v", err)
	}
}

// TestRenewalReserveMissing: a state directory where the reserve cannot be
// written is logged once, and the renewer comes back within an hour until it is
// there. A leftover of a crash goes.
func TestRenewalReserveMissing(t *testing.T) {
	core := enroltest.NewCore(t)
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	core.SetNow(clk.Now)
	store, r := enrolled(t, core, clk)
	var log bytes.Buffer
	r.Log = slog.New(slog.NewTextHandler(&log, nil))
	leftover := filepath.Join(store.Dir(), "."+enrol.RenewalReserveFile+"-123")
	// A directory of that name with something in it: no file can replace it.
	inTheWay := filepath.Join(reservePath(store), "x")
	if err := errors.Join(os.WriteFile(leftover, []byte("half"), 0o600), os.MkdirAll(inTheWay, 0o700)); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		wait, err := r.Step(context.Background())
		if err != nil || wait != time.Hour {
			t.Fatalf("wait %v, %v", wait, err)
		}
		clk.Advance(wait)
	}
	if n := strings.Count(log.String(), "reserve"); n == 0 || strings.Count(log.String(), "level=WARN") != 1 {
		t.Fatalf("log: %s", log.String())
	}
	if _, err := os.Stat(leftover); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the leftover is still there: %v", err)
	}
	if err := os.RemoveAll(reservePath(store)); err != nil {
		t.Fatal(err)
	}
	wait, err := r.Step(context.Background())
	if err != nil || !clk.Now().Add(wait).Equal(store.RenewAt()) {
		t.Fatalf("wait %v, %v", wait, err)
	}
	if fi, err := os.Stat(reservePath(store)); err != nil || fi.Size() != fsutil.ReserveSize {
		t.Fatalf("the reserve is not there: %v", err)
	}
	clk.Advance(wait)
	wait, err = r.Step(context.Background())
	if err != nil || wait <= time.Hour {
		t.Fatalf("after a renewal: wait %v, %v", wait, err)
	}

	// The same directly after a renewal.
	if err := errors.Join(os.Remove(reservePath(store)), os.MkdirAll(inTheWay, 0o700)); err != nil {
		t.Fatal(err)
	}
	clk.Advance(wait)
	before := store.NotAfter()
	if wait, err = r.Step(context.Background()); err != nil || wait != time.Hour || !store.NotAfter().After(before) {
		t.Fatalf("after a renewal without the reserve: wait %v, %v", wait, err)
	}
}
