package buffer_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/buffer"
	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/retry"
	"github.com/uvamai/meiscope-collector/internal/submit"
	"github.com/uvamai/meiscope-collector/internal/submit/submittest"
)

var t0 = time.Date(2026, 10, 24, 0, 0, 0, 0, time.UTC)

func key(t *testing.T) credential.Secret {
	t.Helper()
	k := make([]byte, buffer.KeySize)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return credential.NewSecret(string(k))
}

func obs(i int) submit.Observation {
	return submit.Observation{
		Target:     submit.Target{Kind: submit.KindFile, Host: "app01.example.test", Path: "/opt/app/k" + strconv.Itoa(i) + ".jks"},
		Method:     submit.MethodAdapter,
		ObservedAt: t0,
		Outcome:    submit.OutcomeReached,
		Adapter:    &submit.AdapterEvidence{Source: "osquery", File: &submit.FileDigest{SHA256: strings.Repeat("0a", 32)}},
	}
}

func open(t *testing.T, dir string, k credential.Secret, clk clock.Clock, mod func(*buffer.Options)) *buffer.Buffer {
	t.Helper()
	o := buffer.Options{Dir: dir, Key: k, Clock: clk}
	if mod != nil {
		mod(&o)
	}
	b, err := buffer.Open(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b
}

func newCore(t *testing.T) *submittest.Core {
	t.Helper()
	c, err := submittest.NewProposedCore()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func noRetry(core *submittest.Core, clk clock.Clock) *submit.Client {
	c, _ := submit.New(core.URL, core.Client(), submit.WithClock(clk), submit.WithRetry(retry.Policy{Attempts: 0}))
	return c
}

func paths(t *testing.T, core *submittest.Core) []string {
	t.Helper()
	var out []string
	for _, raw := range core.Batches() {
		var b submit.ObservationBatch
		if err := json.Unmarshal(raw, &b); err != nil {
			t.Fatal(err)
		}
		for _, o := range b.Observations {
			out = append(out, o.Target.Path)
		}
	}
	return out
}

func wantPaths(n, from int) []string {
	var w []string
	for i := from; i < from+n; i++ {
		w = append(w, "/opt/app/k"+strconv.Itoa(i)+".jks")
	}
	return w
}

func equal(a, b []string) bool { return strings.Join(a, ",") == strings.Join(b, ",") }

// TestSurvivesRestartAndReplaysInOrder: observations buffered while the
// core is down, a restart in between, then replay in order, each once.
func TestSurvivesRestartAndReplaysInOrder(t *testing.T) {
	core := newCore(t)
	dir, k, clk := t.TempDir(), key(t), clock.NewFake(t0)
	sub := noRetry(core, clk)

	b := open(t, dir, k, clk, nil)
	for i := 0; i < 5; i++ {
		if err := b.Enqueue(context.Background(), []submit.Observation{obs(i)}); err != nil {
			t.Fatal(err)
		}
	}
	core.FailNext(http.StatusServiceUnavailable)
	if _, err := b.Flush(context.Background(), sub, 2); err == nil {
		t.Fatal("flush succeeded against a failing core")
	}
	if b.Depth() != 5 || len(core.Batches()) != 0 {
		t.Fatalf("depth %d, batches %d", b.Depth(), len(core.Batches()))
	}
	_ = b.Close() // the process dies; the buffer is reopened from disk
	b = open(t, dir, k, clk, nil)
	if b.Depth() != 5 {
		t.Fatalf("depth after restart %d", b.Depth())
	}
	if err := b.Enqueue(context.Background(), []submit.Observation{obs(5), obs(6)}); err != nil {
		t.Fatal(err)
	}
	res, err := b.Flush(context.Background(), sub, 2)
	if err != nil || res.Sent != 7 || res.Accepted != 7 || res.Duplicates != 0 || res.Remaining != 0 {
		t.Fatalf("flush %+v, %v", res, err)
	}
	if got := paths(t, core); !equal(got, wantPaths(7, 0)) {
		t.Fatalf("core received %v", got)
	}
	_ = b.Close()
	b = open(t, dir, k, clk, nil)
	if b.Depth() != 0 {
		t.Fatalf("depth after ack and restart %d", b.Depth())
	}
	res, err = b.Flush(context.Background(), sub, 0)
	if err != nil || res.Sent != 0 || len(paths(t, core)) != 7 {
		t.Fatalf("second flush %+v, %v, %d observations at the core", res, err, len(paths(t, core)))
	}
}

type failAfter struct {
	sub *submit.Client
	ok  int
}

func (f *failAfter) Submit(ctx context.Context, o []submit.Observation) (submit.Result, error) {
	if f.ok == 0 {
		return submit.Result{}, errors.New("core unreachable")
	}
	f.ok--
	return f.sub.Submit(ctx, o)
}

// TestPartialFlushThenRestart: the core accepts the first batch and then
// goes away; after a restart only the unaccepted remainder is replayed.
func TestPartialFlushThenRestart(t *testing.T) {
	core := newCore(t)
	dir, k, clk := t.TempDir(), key(t), clock.NewFake(t0)
	sub := noRetry(core, clk)
	b := open(t, dir, k, clk, nil)
	var all []submit.Observation
	for i := 0; i < 6; i++ {
		all = append(all, obs(i))
	}
	if err := b.Enqueue(context.Background(), all); err != nil {
		t.Fatal(err)
	}
	res, err := b.Flush(context.Background(), &failAfter{sub: sub, ok: 1}, 2)
	if err == nil || res.Sent != 2 || res.Remaining != 4 {
		t.Fatalf("flush %+v, %v", res, err)
	}
	_ = b.Close()
	b = open(t, dir, k, clk, nil)
	if res, err = b.Flush(context.Background(), sub, 2); err != nil || res.Sent != 4 {
		t.Fatalf("resume %+v, %v", res, err)
	}
	if got := paths(t, core); !equal(got, wantPaths(6, 0)) {
		t.Fatalf("core received %v (want each once, in order)", got)
	}
}

// TestOutage24h takes the core away for 24 hours of (fake) time while
// adapters keep producing, with a collector restart in the middle; after
// recovery the core holds exactly what was produced, in order.
func TestOutage24h(t *testing.T) {
	core := newCore(t)
	dir, k, clk := t.TempDir(), key(t), clock.NewFake(t0)
	sub := noRetry(core, clk)
	b := open(t, dir, k, clk, nil)
	produced := 0
	for hour := 0; hour < 24; hour++ {
		var batch []submit.Observation
		for j := 0; j < 50; j++ {
			batch = append(batch, obs(produced))
			produced++
		}
		if err := b.Enqueue(context.Background(), batch); err != nil {
			t.Fatal(err)
		}
		core.FailNext(http.StatusBadGateway)
		if _, err := b.Flush(context.Background(), sub, 100); err == nil {
			t.Fatal("flush succeeded during the outage")
		}
		clk.Advance(time.Hour)
		if hour == 11 {
			_ = b.Close()
			b = open(t, dir, k, clk, nil)
		}
	}
	if b.Depth() != produced || b.Expired() != 0 {
		t.Fatalf("depth %d expired %d, produced %d", b.Depth(), b.Expired(), produced)
	}
	res, err := b.Flush(context.Background(), sub, 100)
	if err != nil || res.Sent != produced || res.Accepted != produced || res.Rejected != 0 || res.Remaining != 0 {
		t.Fatalf("recovery %+v, %v", res, err)
	}
	if got := paths(t, core); !equal(got, wantPaths(produced, 0)) {
		t.Fatalf("core holds %d observations, want %d in order", len(got), produced)
	}
}

func TestExpiresAfter72h(t *testing.T) {
	dir, k, clk := t.TempDir(), key(t), clock.NewFake(t0)
	b := open(t, dir, k, clk, nil)
	if err := b.Enqueue(context.Background(), []submit.Observation{obs(0)}); err != nil {
		t.Fatal(err)
	}
	clk.Advance(71 * time.Hour)
	if err := b.Enqueue(context.Background(), []submit.Observation{obs(1)}); err != nil {
		t.Fatal(err)
	}
	if b.Depth() != 2 || b.Expired() != 0 {
		t.Fatalf("depth %d expired %d at 71h", b.Depth(), b.Expired())
	}
	clk.Advance(2 * time.Hour) // the first is now 73h old
	core := newCore(t)
	res, err := b.Flush(context.Background(), noRetry(core, clk), 10)
	if err != nil || res.Sent != 1 || b.Expired() != 1 {
		t.Fatalf("flush %+v %v expired %d", res, err, b.Expired())
	}
	if got := paths(t, core); !equal(got, wantPaths(1, 1)) {
		t.Fatalf("core received %v", got)
	}
}

func TestBoundedAndCompacts(t *testing.T) {
	dir, k, clk := t.TempDir(), key(t), clock.NewFake(t0)
	b := open(t, dir, k, clk, func(o *buffer.Options) { o.MaxBytes = 4000 })
	n := 0
	var err error
	for ; err == nil && n < 100; n++ {
		err = b.Enqueue(context.Background(), []submit.Observation{obs(n)})
	}
	if !errors.Is(err, buffer.ErrFull) || b.Depth() != n-1 {
		t.Fatalf("err %v depth %d n %d", err, b.Depth(), n)
	}
	core := newCore(t)
	if _, err := b.Flush(context.Background(), noRetry(core, clk), 3); err != nil {
		t.Fatal(err)
	}
	if err := b.Enqueue(context.Background(), []submit.Observation{obs(1000)}); err != nil {
		t.Fatalf("enqueue after drain: %v", err)
	}
	fi, _ := os.Stat(filepath.Join(dir, "buffer.log"))
	if fi.Size() > 4000 {
		t.Fatalf("log is %d bytes, over the bound", fi.Size())
	}
}

func TestCompactionKeepsOrderWithPending(t *testing.T) {
	dir, k, clk := t.TempDir(), key(t), clock.NewFake(t0)
	core := newCore(t)
	sub := noRetry(core, clk)
	mod := func(o *buffer.Options) { o.MaxBytes = 3000 }
	b := open(t, dir, k, clk, mod)
	var first []submit.Observation
	for i := 0; i < 6; i++ {
		first = append(first, obs(i))
	}
	if err := b.Enqueue(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Flush(context.Background(), &failAfter{sub: sub, ok: 1}, 4); err == nil {
		t.Fatal("expected the second batch to fail")
	}
	if err := b.Enqueue(context.Background(), []submit.Observation{obs(6), obs(7)}); err != nil {
		t.Fatal(err)
	}
	_ = b.Close()
	b = open(t, dir, k, clk, mod)
	if _, err := b.Flush(context.Background(), sub, 100); err != nil {
		t.Fatal(err)
	}
	if got := paths(t, core); !equal(got, wantPaths(8, 0)) {
		t.Fatalf("core received %v", got)
	}
}

func TestTornTailAndWrongKey(t *testing.T) {
	dir, k, clk := t.TempDir(), key(t), clock.NewFake(t0)
	b := open(t, dir, k, clk, nil)
	if err := b.Enqueue(context.Background(), []submit.Observation{obs(0), obs(1)}); err != nil {
		t.Fatal(err)
	}
	_ = b.Close()
	f, err := os.OpenFile(filepath.Join(dir, "buffer.log"), os.O_APPEND|os.O_WRONLY, 0o600) //nolint:gosec // test-only, synthetic value
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte{0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 1, 0, 'x', 'y'}) // a crash mid-write
	_ = f.Close()
	b = open(t, dir, k, clk, nil)
	if b.Depth() != 2 {
		t.Fatalf("depth %d after a torn tail", b.Depth())
	}
	if err := b.Enqueue(context.Background(), []submit.Observation{obs(2)}); err != nil || b.Depth() != 3 {
		t.Fatalf("enqueue after recovery: %v depth %d", err, b.Depth())
	}
	_ = b.Close()
	if _, err := buffer.Open(buffer.Options{Dir: dir, Key: key(t), Clock: clk}); err == nil || !strings.Contains(err.Error(), "wrong buffer key") {
		t.Fatalf("wrong key: %v", err)
	}
	if _, err := buffer.Open(buffer.Options{Dir: dir, Key: credential.NewSecret("short")}); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestEncryptedAtRest(t *testing.T) {
	dir, k, clk := t.TempDir(), key(t), clock.NewFake(t0)
	b := open(t, dir, k, clk, nil)
	o := obs(0)
	o.Target.Host = "plaintext-marker.example.test"
	if err := b.Enqueue(context.Background(), []submit.Observation{o}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "buffer.log")) //nolint:gosec // test-only, synthetic value
	if len(raw) == 0 || strings.Contains(string(raw), "plaintext-marker") || strings.Contains(string(raw), "keystore") {
		t.Fatal("buffer content is readable on disk")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*"))
	for _, f := range files {
		if c, _ := os.ReadFile(f); strings.Contains(string(c), k.Reveal()) { //nolint:gosec // test-only
			t.Fatalf("key written to %s", f)
		}
	}
	_ = b.Close()
	if err := b.Enqueue(context.Background(), nil); err == nil {
		t.Fatal("enqueue on a closed buffer")
	}
}

func TestRejectedObservationsAreAcknowledged(t *testing.T) {
	core := newCore(t)
	dir, k, clk := t.TempDir(), key(t), clock.NewFake(t0)
	b := open(t, dir, k, clk, nil)
	bad := obs(1)
	bad.Target.Port = 443 // a file target has no port: the core rejects it
	if err := b.Enqueue(context.Background(), []submit.Observation{obs(0), bad}); err != nil {
		t.Fatal(err)
	}
	res, err := b.Flush(context.Background(), noRetry(core, clk), 10)
	if err != nil || res.Accepted != 1 || res.Rejected != 1 || res.Remaining != 0 {
		t.Fatalf("flush %+v, %v", res, err)
	}
}

// TestUnknownRejectionCode: a newer core may answer with a rejection code
// this collector does not know (the contract's x-extensible-enum, 0.4.1).
// The collector logs each such code once, counts the observations as
// rejected under "unknown:<code>", acknowledges them (resending cannot
// succeed) and carries on.
func TestUnknownRejectionCode(t *testing.T) {
	core := newCore(t)
	dir, k, clk := t.TempDir(), key(t), clock.NewFake(t0)
	var logs bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&logs, nil))
	sub, err := submit.New(core.URL, core.Client(), submit.WithClock(clk), submit.WithRetry(retry.Policy{Attempts: 0}), submit.WithLogger(log))
	if err != nil {
		t.Fatal(err)
	}
	b := open(t, dir, k, clk, func(o *buffer.Options) { o.Log = log })
	for i := 0; i < 4; i++ {
		if err := b.Enqueue(context.Background(), []submit.Observation{obs(i)}); err != nil {
			t.Fatal(err)
		}
	}
	core.RejectNext("quarantined_by_policy", "quarantined_by_policy", "rate_limited")
	res, err := b.Flush(context.Background(), sub, 2)
	if err != nil || res.Sent != 4 || res.Accepted != 1 || res.Rejected != 3 || res.Remaining != 0 {
		t.Fatalf("flush %+v, %v", res, err)
	}
	want := map[string]int{"unknown:quarantined_by_policy": 2, "unknown:rate_limited": 1}
	if len(res.Reasons) != len(want) {
		t.Errorf("reasons %v, want %v", res.Reasons, want)
	}
	for r, n := range want {
		if res.Reasons[r] != n {
			t.Errorf("reason %s counted %d times, want %d (reasons %v)", r, res.Reasons[r], n, res.Reasons)
		}
	}
	// A later code in the same run is still logged once.
	core.RejectNext("quarantined_by_policy")
	if err := b.Enqueue(context.Background(), []submit.Observation{obs(4)}); err != nil {
		t.Fatal(err)
	}
	if res, err = b.Flush(context.Background(), sub, 0); err != nil || res.Reasons["unknown:quarantined_by_policy"] != 1 || res.Remaining != 0 {
		t.Fatalf("second flush %+v, %v", res, err)
	}
	for code, n := range map[string]int{"quarantined_by_policy": 1, "rate_limited": 1} {
		if got := strings.Count(logs.String(), `"code":"`+code+`"`); got != n {
			t.Errorf("code %s logged %d times, want %d:\n%s", code, got, n, logs.String())
		}
	}
	// Not retried: the rejected observations were acknowledged and are not
	// sent again.
	if res, err = b.Flush(context.Background(), sub, 0); err != nil || res.Sent != 0 || b.Depth() != 0 {
		t.Fatalf("third flush %+v, %v, depth %d", res, err, b.Depth())
	}
	if got := paths(t, core); !equal(got, wantPaths(5, 0)) {
		t.Fatalf("core received %v", got)
	}
}

// TestRefusedFlushLeavesTheBufferUntouched: a core that answers 401 (the
// collector is revoked or retired) gets nothing acknowledged: the buffer
// file is byte for byte what it was, and everything is sent, in order, once
// the core accepts the collector again.
func TestRefusedFlushLeavesTheBufferUntouched(t *testing.T) {
	core := newCore(t)
	dir, k, clk := t.TempDir(), key(t), clock.NewFake(t0)
	sub := noRetry(core, clk)
	b := open(t, dir, k, clk, nil)
	if err := b.Enqueue(context.Background(), []submit.Observation{obs(0), obs(1), obs(2)}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Clean(filepath.Join(dir, "buffer.log")))
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		core.FailNext(http.StatusUnauthorized)
		if _, err := b.Flush(context.Background(), sub, 2); !submit.IsPermanent(err) {
			t.Fatalf("flush against a refusing core: %v", err)
		}
	}
	after, err := os.ReadFile(filepath.Clean(filepath.Join(dir, "buffer.log")))
	if err != nil {
		t.Fatal(err)
	}
	if b.Depth() != 3 || !bytes.Equal(before, after) || len(core.Batches()) != 0 {
		t.Fatalf("depth %d, buffer changed %t, batches %d", b.Depth(), !bytes.Equal(before, after), len(core.Batches()))
	}
	res, err := b.Flush(context.Background(), sub, 2)
	if err != nil || res.Sent != 3 || res.Accepted != 3 || res.Remaining != 0 {
		t.Fatalf("flush after recovery %+v, %v", res, err)
	}
	if got := paths(t, core); !equal(got, wantPaths(3, 0)) {
		t.Fatalf("core received %v", got)
	}
}
