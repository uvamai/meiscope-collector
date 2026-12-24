package buffer_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/buffer"
	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/submit"
	"github.com/uvamai/meiscope-collector/internal/submit/submittest"
)

// The tests in this file are about a core that has its own switch for
// local-store observations off (CUR-1). obs(i) is one of those.

// endpoint and ctEntry are observations that switch does not concern.
func endpoint(i int) submit.Observation {
	return submit.Observation{
		Target: submit.Target{Kind: submit.KindHostPortSNI, Host: "web01.example.test", Port: 443 + i}, Method: submit.MethodProbe,
		ObservedAt: t0, Outcome: submit.OutcomeRefused,
	}
}

func ctEntry() submit.Observation {
	return submit.Observation{
		Target: submit.Target{Kind: submit.KindCTLog, Host: "ct.example.test", Port: 443}, Method: submit.MethodCT,
		ObservedAt: t0, Outcome: submit.OutcomeCertSeen, ServedChain: [][]byte{{0x30, 0x01}},
		CTEntry: &submit.CTEntry{Source: submit.CTSourceLog},
	}
}

func files(n, from int) []submit.Observation {
	var out []submit.Observation
	for i := from; i < from+n; i++ {
		out = append(out, obs(i))
	}
	return out
}

func mustEnqueue(t *testing.T, b *buffer.Buffer, o ...submit.Observation) {
	t.Helper()
	if err := b.Enqueue(context.Background(), o); err != nil {
		t.Fatal(err)
	}
}

func flush(t *testing.T, b *buffer.Buffer, sub buffer.Submitter, batch int) buffer.FlushResult {
	t.Helper()
	res, err := b.Flush(context.Background(), sub, batch)
	if err != nil {
		t.Fatalf("flush %+v, %v", res, err)
	}
	return res
}

func release(t *testing.T, b *buffer.Buffer, sub buffer.Submitter, batch int) buffer.FlushResult {
	t.Helper()
	res, err := b.Release(context.Background(), sub, batch)
	if err != nil {
		t.Fatalf("release %+v, %v", res, err)
	}
	return res
}

func wantAtCore(t *testing.T, core *submittest.Core, accepted, duplicates int) {
	t.Helper()
	if a, d := len(core.Accepted()), core.Duplicates(); a != accepted || d != duplicates || len(core.Errors()) != 0 {
		t.Fatalf("the core stored %d and saw %d duplicates (errors %v), want %d and %d", a, d, core.Errors(), accepted, duplicates)
	}
}

func snapshot(t *testing.T, dir string, names ...string) map[string][]byte {
	t.Helper()
	m := map[string][]byte{}
	for _, n := range names {
		b, err := os.ReadFile(filepath.Clean(filepath.Join(dir, n)))
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		m[n] = b
	}
	return m
}

// restore puts files back to a snapshot; one that did not exist is removed.
func restore(t *testing.T, dir string, m map[string][]byte) {
	t.Helper()
	for n, b := range m {
		p := filepath.Join(dir, n)
		var err error
		if b == nil {
			err = os.Remove(p)
		} else {
			err = os.WriteFile(p, b, 0o600)
		}
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
}

// TestSwitchedOffObservationsAreHeldAndTheRestGoesThrough: in one batch the
// observations the core has switched off are held, a really invalid one is
// final and the others arrive. While some are held the buffer takes more of
// the others only. The held ones survive a restart and any time, cost one
// observation per attempt, and arrive once, in order, when the switch is on.
func TestSwitchedOffObservationsAreHeldAndTheRestGoesThrough(t *testing.T) {
	core := newCore(t)
	core.SetLocalStore(false)
	dir, k, clk := t.TempDir(), key(t), clock.NewFake(t0)
	sub := noRetry(core, clk)
	var logs bytes.Buffer
	b := open(t, dir, k, clk, func(o *buffer.Options) { o.Log = slog.New(slog.NewTextHandler(&logs, nil)) })
	bad := obs(99)
	bad.Target.Port = 443
	mustEnqueue(t, b, obs(0), endpoint(0), obs(1), bad, ctEntry(), obs(2))
	res := flush(t, b, sub, 0)
	if res.Sent != 6 || res.Accepted != 2 || res.Rejected != 1 || res.Held != 3 || res.Remaining != 0 || b.Depth() != 0 || b.Held() != 3 {
		t.Fatalf("flush %+v, depth %d, held %d", res, b.Depth(), b.Held())
	}
	if len(res.Reasons) != 1 || res.Reasons["invalid_target"] != 1 {
		t.Fatalf("reasons %v", res.Reasons)
	}
	if n := strings.Count(logs.String(), "rejected by the core"); n != 1 {
		t.Fatalf("%d rejections logged, want the final one only:\n%s", n, logs.String())
	}
	wantAtCore(t, core, 2, 0)

	if err := b.Enqueue(context.Background(), []submit.Observation{obs(3), endpoint(1)}); !errors.Is(err, submit.ErrWithheld) {
		t.Fatalf("enqueue while held: %v", err)
	}
	mustEnqueue(t, b, endpoint(2))
	if res = flush(t, b, sub, 0); res.Accepted != 2 || res.Held != 0 || b.Held() != 3 {
		t.Fatalf("flush %+v, held %d", res, b.Held())
	}

	_ = b.Close()
	clk.Advance(100 * 24 * time.Hour)
	b = open(t, dir, k, clk, nil)
	for range 3 {
		sent := len(core.Batches())
		if res = release(t, b, sub, 0); res.Sent != 0 || res.Remaining != 3 || b.Held() != 3 {
			t.Fatalf("release while off %+v, held %d", res, b.Held())
		}
		last := core.Batches()[sent:]
		if len(last) != 1 || bytes.Count(last[0], []byte(`"kind":`)) != 1 {
			t.Fatalf("an attempt sent %d batches: %s", len(last), last)
		}
	}
	if b.Expired() != 0 {
		t.Fatalf("%d expired", b.Expired())
	}
	core.SetLocalStore(true)
	before := len(paths(t, core))
	if res = release(t, b, sub, 0); res.Sent != 3 || res.Accepted != 3 || res.Remaining != 0 || b.Held() != 0 {
		t.Fatalf("release %+v, held %d", res, b.Held())
	}
	if got := paths(t, core)[before:]; !equal(got, wantPaths(3, 0)) {
		t.Fatalf("released %v", got)
	}
	wantAtCore(t, core, 7, 0)
	// Nothing held: no request, and local-store observations are taken again.
	sent := len(core.Batches())
	release(t, b, sub, 0)
	if len(core.Batches()) != sent {
		t.Fatal("a release with nothing held made a request")
	}
	mustEnqueue(t, b, obs(3))
	flush(t, b, sub, 0)
	wantAtCore(t, core, 8, 0)
	_ = b.Close()
	if b = open(t, dir, k, clk, nil); b.Held() != 0 || b.Depth() != 0 {
		t.Fatalf("after a restart: held %d, depth %d", b.Held(), b.Depth())
	}
}

// TestCrashBetweenHoldingAndAcknowledging: the held copy is on disk but the
// batch was not acknowledged. Both are sent later; the core stores one.
func TestCrashBetweenHoldingAndAcknowledging(t *testing.T) {
	core := newCore(t)
	core.SetLocalStore(false)
	dir, k, clk := t.TempDir(), key(t), clock.NewFake(t0)
	sub := noRetry(core, clk)
	b := open(t, dir, k, clk, nil)
	mustEnqueue(t, b, files(5, 0)...)
	before := snapshot(t, dir, "buffer.log", "acked.json")
	flush(t, b, sub, 0)
	_ = b.Close()
	restore(t, dir, before)
	b = open(t, dir, k, clk, nil)
	if b.Depth() != 5 || b.Held() != 5 {
		t.Fatalf("after the crash: depth %d, held %d", b.Depth(), b.Held())
	}
	flush(t, b, sub, 0) // still off
	core.SetLocalStore(true)
	release(t, b, sub, 0)
	flush(t, b, sub, 0)
	wantAtCore(t, core, 5, 5)
}

// TestCrashBeforeTheHoldIsOnDisk: a crash after the core's answer and before
// anything was written leaves the batch where it was.
func TestCrashBeforeTheHoldIsOnDisk(t *testing.T) {
	core := newCore(t)
	core.SetLocalStore(false)
	dir, k, clk := t.TempDir(), key(t), clock.NewFake(t0)
	sub := noRetry(core, clk)
	b := open(t, dir, k, clk, nil)
	mustEnqueue(t, b, files(5, 0)...)
	before := snapshot(t, dir, buffer.Files()...)
	flush(t, b, sub, 0)
	_ = b.Close()
	restore(t, dir, before)
	b = open(t, dir, k, clk, nil)
	if b.Depth() != 5 || b.Held() != 0 {
		t.Fatalf("after the crash: depth %d, held %d", b.Depth(), b.Held())
	}
	core.SetLocalStore(true)
	flush(t, b, sub, 0)
	wantAtCore(t, core, 5, 0)
}

// TestCrashDuringRelease: the core took the held observations, but that was
// not recorded. They are sent again and the core counts duplicates.
func TestCrashDuringRelease(t *testing.T) {
	core := newCore(t)
	core.SetLocalStore(false)
	dir, k, clk := t.TempDir(), key(t), clock.NewFake(t0)
	sub := noRetry(core, clk)
	b := open(t, dir, k, clk, nil)
	mustEnqueue(t, b, files(5, 0)...)
	flush(t, b, sub, 0)
	before := snapshot(t, dir, buffer.Files()...)
	core.SetLocalStore(true)
	release(t, b, sub, 0)
	_ = b.Close()
	restore(t, dir, before)
	b = open(t, dir, k, clk, nil)
	release(t, b, sub, 0)
	wantAtCore(t, core, 5, 5)
	if b.Held() != 0 {
		t.Fatalf("held %d", b.Held())
	}
}

// TestReleaseInterrupted: the core goes away after the first held batch; the
// rest stays held, in order, and local-store observations stay refused.
func TestReleaseInterrupted(t *testing.T) {
	core := newCore(t)
	core.SetLocalStore(false)
	dir, k, clk := t.TempDir(), key(t), clock.NewFake(t0)
	sub := noRetry(core, clk)
	b := open(t, dir, k, clk, nil)
	mustEnqueue(t, b, files(7, 0)...)
	flush(t, b, sub, 3)
	core.SetLocalStore(true)
	before := len(paths(t, core))
	res, err := b.Release(context.Background(), &failAfter{sub: sub, ok: 2}, 3) // one, then three
	if err == nil || res.Sent != 4 || b.Held() != 3 {
		t.Fatalf("release %+v, %v, held %d", res, err, b.Held())
	}
	if err := b.Enqueue(context.Background(), files(1, 7)); !errors.Is(err, submit.ErrWithheld) {
		t.Fatalf("enqueue while some are held: %v", err)
	}
	core.FailNext(http.StatusUnauthorized)
	if _, err := b.Release(context.Background(), sub, 3); !submit.IsPermanent(err) || b.Held() != 3 {
		t.Fatalf("release against a refusing core: %v, held %d", err, b.Held())
	}
	release(t, b, sub, 3)
	if got := paths(t, core)[before:]; !equal(got, wantPaths(7, 0)) {
		t.Fatalf("released %v", got)
	}
	wantAtCore(t, core, 7, 0)
}

// TestHeldObservationsAreBounded: a full buffer can be held completely, which
// frees it for the others, and nothing grows while the core's switch is off.
func TestHeldObservationsAreBounded(t *testing.T) {
	const maxBytes = 20_000
	core := newCore(t)
	core.SetLocalStore(false)
	dir, k, clk := t.TempDir(), key(t), clock.NewFake(t0)
	sub := noRetry(core, clk)
	b := open(t, dir, k, clk, func(o *buffer.Options) { o.MaxBytes = maxBytes })
	n := 0
	for ; ; n++ {
		err := b.Enqueue(context.Background(), files(1, n))
		if errors.Is(err, buffer.ErrFull) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	// Moved records are a little longer here: their time has a fraction.
	clk.Advance(123456789 * time.Nanosecond)
	if res := flush(t, b, sub, 10); res.Held != n || b.Held() != n || b.Depth() != 0 {
		t.Fatalf("flush %+v, held %d of %d", res, b.Held(), n)
	}
	size := func() int { return len(snapshot(t, dir, "held.log")["held.log"]) }
	held := size()
	for i := range 50 {
		if err := b.Enqueue(context.Background(), files(10, n)); !errors.Is(err, submit.ErrWithheld) {
			t.Fatal(err)
		}
		mustEnqueue(t, b, endpoint(i))
		release(t, b, sub, 10)
		flush(t, b, sub, 10)
	}
	if got := size(); got != held || got > 2*maxBytes || b.Held() != n || b.Depth() != 0 {
		t.Fatalf("held.log %d bytes, was %d; held %d, depth %d", got, held, b.Held(), b.Depth())
	}
	core.SetLocalStore(true)
	release(t, b, sub, 10)
	wantAtCore(t, core, n+50, 0)
}

// TestHeldRecordsAreNotBufferRecords: the two files are encrypted for their
// own place, so one cannot be passed off as the other, and a wrong key is
// noticed when only held observations are left.
func TestHeldRecordsAreNotBufferRecords(t *testing.T) {
	core := newCore(t)
	core.SetLocalStore(false)
	dir, k, clk := t.TempDir(), key(t), clock.NewFake(t0)
	b := open(t, dir, k, clk, nil)
	mustEnqueue(t, b, files(2, 0)...)
	flush(t, b, noRetry(core, clk), 0)
	_ = b.Close()
	held := snapshot(t, dir, "held.log")["held.log"]
	if len(held) == 0 || bytes.Contains(held, []byte("app01")) {
		t.Fatalf("held.log: %d bytes, or readable", len(held))
	}
	if _, err := buffer.Open(buffer.Options{Dir: dir, Key: key(t), Clock: clk}); err == nil || !strings.Contains(err.Error(), "wrong buffer key") {
		t.Fatalf("open with another key: %v", err)
	}
	other := t.TempDir()
	restore(t, other, map[string][]byte{"buffer.log": held})
	if _, err := buffer.Open(buffer.Options{Dir: other, Key: k, Clock: clk}); err == nil {
		t.Fatal("held records were accepted as buffer records")
	}
}

type answer struct{ res submit.Result }

func (a answer) Submit(context.Context, []submit.Observation) (submit.Result, error) {
	return a.res, nil
}

// TestWithheldIndexOutsideTheBatch: an answer that names an observation
// outside the batch is an error and nothing is acknowledged.
func TestWithheldIndexOutsideTheBatch(t *testing.T) {
	for _, i := range []int{-1, 2} {
		b := open(t, t.TempDir(), key(t), clock.NewFake(t0), nil)
		mustEnqueue(t, b, files(2, 0)...)
		a := answer{submit.Result{Rejected: []submit.Rejection{{Index: i, Code: "invalid_target", Message: submittest.LocalStoreDisabledMessage}}}}
		if _, err := b.Flush(context.Background(), a, 0); err == nil || b.Depth() != 2 || b.Held() != 0 {
			t.Fatalf("index %d: %v, depth %d, held %d", i, err, b.Depth(), b.Held())
		}
	}
}
