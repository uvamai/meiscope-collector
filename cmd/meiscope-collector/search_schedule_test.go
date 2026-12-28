package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/runner"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// TestSearchOrderBesideNormalOrderThroughSchedule: a signed search order and a
// normal order are handed to the real schedule together. The search order is
// checked and refused (so it never runs), and the normal order still runs.
func TestSearchOrderBesideNormalOrderThroughSchedule(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := scope.NewKeyring(map[string]ed25519.PublicKey{"k1": pub})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	sign := func(v any) scope.Signed {
		payload, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return scope.Signed{Payload: payload, Signature: ed25519.Sign(priv, payload), KeyID: "k1"}
	}
	normal := scope.Scope{
		ID: "normal", TenantID: "tenant", Version: 1,
		Targets:       []scope.Target{{Host: "www.example.test", Port: 443}},
		Policy:        scope.ScanPolicy{RatePer24: 1, Burst: 1},
		Authorisation: scope.Authorisation{By: "owner@example.test", At: now.Add(-time.Hour), Document: "TEST-1"},
		NotBefore:     now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
	}
	searchOrder := scope.Scope{
		ID: "search", TenantID: "tenant", Version: 1,
		Search:        &scope.Search{Ranges: []string{"10.20.0.0/24"}, Ports: []int{443}, MaxPerSecond: 10},
		Policy:        scope.ScanPolicy{RatePer24: 1, Burst: 1},
		Authorisation: scope.Authorisation{By: "owner@example.test", At: now.Add(-time.Hour), Document: "TEST-1"},
		NotBefore:     now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
	}
	tr, err := scope.LoadTracker("")
	if err != nil {
		t.Fatal(err)
	}
	var ran []string
	s := newSchedule(
		func() ([]scope.Signed, error) { return []scope.Signed{sign(searchOrder), sign(normal)}, nil },
		func() (scope.Keyring, error) { return ring, nil },
		tr, quietLog(), nil, nil, false,
	)
	s.runFn = func(ctx context.Context, sc *scope.Scope, emit func(submit.Observation)) (runner.Report, error) {
		ran = append(ran, sc.ID)
		return runner.Report{}, nil
	}
	s.submit = func(context.Context, []submit.Observation) error { return nil }
	s.tick(context.Background())
	s.wg.Wait()
	if len(ran) != 1 || ran[0] != "normal" {
		t.Fatalf("schedule ran %v, want only the normal order (the search is refused)", ran)
	}
}
