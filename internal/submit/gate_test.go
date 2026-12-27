package submit_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

type gateFunc func([]submit.Observation) error

func (f gateFunc) Check(obs []submit.Observation) error { return f(obs) }

// TestEveryBatchPassesTheGate: the gate sees exactly the observations of each
// request, at every try to send, and what it refuses is not sent.
func TestEveryBatchPassesTheGate(t *testing.T) {
	for _, none := range []submit.Gate{nil, gateFunc(nil), (*privacy.Policy)(nil)} {
		if _, err := submit.New("https://core.example.test", nil, none); err == nil {
			t.Errorf("a client without a gate (%T)", none)
		}
	}
	core := newCore(t)
	closed := errors.New("closed")
	var seen []int64
	stop := int64(-1)
	cl, err := submit.New(core.URL, core.Client(), gateFunc(func(obs []submit.Observation) error {
		for i := range obs {
			if n := *obs[i].CTEntry.EntryIndex; n == stop {
				return closed
			}
			seen = append(seen, *obs[i].CTEntry.EntryIndex)
		}
		return nil
	}), submit.WithBatchSize(2))
	if err != nil {
		t.Fatal(err)
	}
	obs := []submit.Observation{ctObservation(0), ctObservation(1), ctObservation(2), ctObservation(3), ctObservation(4)}
	if _, err := cl.Submit(context.Background(), obs); err != nil || len(seen) != len(obs) || len(core.Batches()) != 3 {
		t.Fatalf("%v, the gate saw %v, %d batches", err, seen, len(core.Batches()))
	}
	stop = *obs[3].CTEntry.EntryIndex
	if _, err := cl.Submit(context.Background(), obs); !errors.Is(err, closed) || len(core.Batches()) != 4 {
		t.Fatalf("%v, %d batches, want the first one again and no other", err, len(core.Batches()))
	}
}

// TestThePolicyIsAGate: with the zero Policy nothing is sent, and in
// metadata-only mode nothing that did not go through Apply.
func TestThePolicyIsAGate(t *testing.T) {
	hashing, err := privacy.MetadataOnly(privacy.NewKey())
	if err != nil {
		t.Fatal(err)
	}
	obs := []submit.Observation{{
		Target: submit.Target{Kind: submit.KindHostPortSNI, Host: "web01.example.test", Port: 443}, Method: submit.MethodProbe,
		ObservedAt: time.Date(2026, 10, 24, 0, 0, 0, 0, time.UTC), Outcome: submit.OutcomeRefused,
	}}
	masked, _, err := hashing.Apply(obs)
	if err != nil || len(masked) != 1 {
		t.Fatalf("%v, %d observations", err, len(masked))
	}
	var form *privacy.FormError
	for name, c := range map[string]struct {
		policy privacy.Policy
		obs    []submit.Observation
		sent   int
		want   func(error) bool
	}{
		"no mode":             {privacy.Policy{}, obs, 0, func(err error) bool { return errors.Is(err, privacy.ErrNoPolicy) }},
		"no mode, masked":     {privacy.Policy{}, masked, 0, func(err error) bool { return errors.Is(err, privacy.ErrNoPolicy) }},
		"full":                {privacy.Full(), obs, 1, func(err error) bool { return err == nil }},
		"metadata only":       {hashing, masked, 1, func(err error) bool { return err == nil }},
		"metadata only, name": {hashing, obs, 0, func(err error) bool { return errors.As(err, &form) }},
	} {
		core := newCore(t)
		cl, err := submit.New(core.URL, core.Client(), c.policy)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cl.Submit(context.Background(), c.obs); !c.want(err) || len(core.Batches()) != c.sent {
			t.Errorf("%s: %v, %d batches", name, err, len(core.Batches()))
		}
	}
}
