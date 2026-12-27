package enrol_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/identity"
)

func reservePath(store *identity.Store) string {
	return filepath.Join(store.Dir(), enrol.RenewalReserveFile)
}

// TestRenewerReserve: a renewal writes the reserve file in the state directory,
// and a renewal with a missing reserve still succeeds and writes it again.
func TestRenewerReserve(t *testing.T) {
	core := enroltest.NewCore(t)
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	core.SetNow(clk.Now)
	store, r := enrolled(t, core, clk)
	ctx := context.Background()

	if _, err := os.Stat(reservePath(store)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("reserve before renewal: %v", err)
	}

	clk.Advance(store.RenewAt().Sub(clk.Now()))
	if _, err := r.Step(ctx); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(reservePath(store))
	if err != nil || fi.Size() != fsutil.ReserveSize {
		t.Fatalf("reserve after renewal: %v, %d bytes", err, fi.Size())
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("reserve mode %v", fi.Mode())
	}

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
