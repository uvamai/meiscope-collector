package buffer

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

type allWithheld struct{}

func (allWithheld) Submit(_ context.Context, obs []submit.Observation) (submit.Result, error) {
	var r submit.Result
	for i := range obs {
		r.Rejected = append(r.Rejected, submit.Rejection{Index: i, Code: "invalid_target", Message: submit.LocalStoreDisabled + ": off"})
	}
	return r, nil
}

// TestNotAcknowledgedWhenHoldingFails: what cannot be written to held.log
// stays in the buffer.
func TestNotAcknowledgedWhenHoldingFails(t *testing.T) {
	dir := t.TempDir()
	opts := Options{Dir: dir, Key: credential.NewSecret(strings.Repeat("\x07", KeySize))}
	b, err := Open(opts)
	if err != nil {
		t.Fatal(err)
	}
	o := submit.Observation{Target: submit.Target{Kind: submit.KindFile, Host: "h.example.test", Path: "/a"}, Method: submit.MethodAdapter, ObservedAt: time.Now()}
	if err := b.Enqueue(context.Background(), []submit.Observation{o}); err != nil {
		t.Fatal(err)
	}
	_ = b.held.Close() // every write to it fails from here on
	if _, err := b.Flush(context.Background(), allWithheld{}, 0); err == nil {
		t.Fatal("the failure was not reported")
	}
	_ = b.Close()
	if b, err = Open(opts); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	if b.Depth() != 1 || b.Held() != 0 {
		t.Fatalf("after a restart: depth %d, held %d", b.Depth(), b.Held())
	}
}
