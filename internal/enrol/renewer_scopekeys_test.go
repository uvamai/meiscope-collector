package enrol_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/identity"
)

// A core (or an impostor holding a pinned root) that answers a renewal with
// another scope-signing key gets the renewal refused: the old certificate
// and keys stay, the refusal is logged as an error naming the key ids only,
// and the renewal succeeds again once the core answers with the pinned keys.
func TestRenewerRefusesChangedScopeKeys(t *testing.T) {
	core := enroltest.NewCore(t)
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	core.SetNow(clk.Now)
	store, r := enrolled(t, core, clk)
	var logs bytes.Buffer
	r.Log = slog.New(slog.NewJSONHandler(&logs, nil))
	ctx := context.Background()
	pinned := store.ScopeKeys()
	oldNotAfter := store.NotAfter()
	clk.Advance(store.RenewAt().Sub(clk.Now()))

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	attacker := identity.ScopeSigningKey{KeyID: "attacker-1", PublicKey: base64.StdEncoding.EncodeToString(pub)}
	for name, keys := range map[string][]identity.ScopeSigningKey{
		"added":    append(core.ScopeKeys(), attacker),
		"replaced": {attacker},
	} {
		core.SetIssuedScopeKeys(keys...)
		logs.Reset()
		wait, err := r.Step(ctx)
		if err != nil || wait <= 0 {
			t.Fatalf("%s: wait %v, %v", name, wait, err)
		}
		if got := store.ScopeKeys(); !reflect.DeepEqual(got, pinned) {
			t.Fatalf("%s: pinned keys changed to %v", name, got)
		}
		if !store.NotAfter().Equal(oldNotAfter) {
			t.Fatalf("%s: the certificate was replaced", name)
		}
		if st := r.Status(); !strings.Contains(st.LastError, "not pinned") {
			t.Fatalf("%s: status %+v", name, st)
		}
		out := logs.String()
		if !strings.Contains(out, `"level":"ERROR"`) || !strings.Contains(out, "changes the pinned scope-signing keys") || !strings.Contains(out, "attacker-1") {
			t.Fatalf("%s: log %s", name, out)
		}
		if strings.Contains(out, attacker.PublicKey) || strings.Contains(out, pinned[0].PublicKey) {
			t.Fatalf("%s: key material in the log", name)
		}
		if s, err := identity.Load(store.Dir()); err != nil || !reflect.DeepEqual(s.ScopeKeys(), pinned) {
			t.Fatalf("%s: stored identity changed: %v", name, err)
		}
		clk.Advance(wait)
	}

	// The core answers with the pinned key again: renewed.
	core.SetIssuedScopeKeys(core.ScopeKeys()...)
	if _, err := r.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if !store.NotAfter().After(oldNotAfter) || !reflect.DeepEqual(store.ScopeKeys(), pinned) {
		t.Fatalf("not renewed with the pinned keys: not_after %v, keys %v", store.NotAfter(), store.ScopeKeys())
	}
}
