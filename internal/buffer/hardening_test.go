package buffer_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/buffer"
	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// headerSize is the size of a segment's header.
const headerSize = 188

// fiveRecords writes obs(0..4) and returns the path of the segment and the
// size of one record (all five have the same size: their paths differ by one
// digit).
func fiveRecords(t *testing.T, dir string, k credential.Secret, clk clock.Clock) (string, int64) {
	t.Helper()
	b := open(t, dir, k, clk, nil)
	var batch []submit.Observation
	for i := range 5 {
		batch = append(batch, obs(i))
	}
	if err := b.Enqueue(context.Background(), batch); err != nil {
		t.Fatal(err)
	}
	_ = b.Close()
	p := onlySegment(t, dir)
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if (st.Size()-headerSize)%5 != 0 {
		t.Fatalf("records differ in size (%d bytes for 5)", st.Size())
	}
	return p, (st.Size() - headerSize) / 5
}

func patch(t *testing.T, path string, off int64, b []byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY, 0o600) //nolint:gosec // test-only path
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(b, off); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
}

func logTo(buf *bytes.Buffer) func(*buffer.Options) {
	return func(o *buffer.Options) { o.Log = slog.New(slog.NewTextHandler(buf, nil)) }
}

// TestCorruptMiddleRecordIsSkipped: one record that no longer authenticates
// is skipped by its length; the valid records after it are kept and
// replayed in order.
func TestCorruptMiddleRecordIsSkipped(t *testing.T) {
	dir, k, clk := t.TempDir(), key(t), clock.NewFake(t0)
	p, size := fiveRecords(t, dir, k, clk)
	patch(t, p, headerSize+2*size+30, []byte{0xff, 0x00, 0xff}) // inside record 2's ciphertext

	var logs bytes.Buffer
	b := open(t, dir, k, clk, logTo(&logs))
	if b.Depth() != 4 || b.Corrupt() != 1 {
		t.Fatalf("depth %d, corrupt %d; want 4 and 1", b.Depth(), b.Corrupt())
	}
	if !strings.Contains(logs.String(), "level=ERROR") || !strings.Contains(logs.String(), "records=1") {
		t.Fatalf("not logged loudly: %s", logs.String())
	}
	if st, _ := os.Stat(p); st.Size() != headerSize+5*size {
		t.Fatalf("log truncated to %d bytes; the records after the corrupt one must stay", st.Size())
	}
	// New records still append after the skipped one, and the replay order holds.
	if err := b.Enqueue(context.Background(), []submit.Observation{obs(5)}); err != nil {
		t.Fatal(err)
	}
	core := newCore(t)
	if _, err := b.Flush(context.Background(), noRetry(core, clk), 1000); err != nil {
		t.Fatal(err)
	}
	got := paths(t, core)
	want := []string{"/opt/app/k0.jks", "/opt/app/k1.jks", "/opt/app/k3.jks", "/opt/app/k4.jks", "/opt/app/k5.jks"}
	if !equal(got, want) {
		t.Fatalf("replayed %v, want %v", got, want)
	}
}

// TestCorruptLastRecord: one that no longer authenticates at the end costs only
// itself, and what comes later is not mistaken for it.
func TestCorruptLastRecord(t *testing.T) {
	dir, k, clk := t.TempDir(), key(t), clock.NewFake(t0)
	p, size := fiveRecords(t, dir, k, clk)
	patch(t, p, headerSize+4*size+30, []byte{0xff, 0x00, 0xff})
	b := open(t, dir, k, clk, nil)
	if b.Depth() != 4 || b.Corrupt() != 1 {
		t.Fatalf("depth %d, corrupt %d", b.Depth(), b.Corrupt())
	}
	mustEnqueue(t, b, obs(5))
	_ = b.Close()
	if b = open(t, dir, k, clk, nil); b.Depth() != 5 || b.Corrupt() != 1 {
		t.Fatalf("after a restart: depth %d, corrupt %d", b.Depth(), b.Corrupt())
	}
}

// TestBrokenFraming: a damaged length cannot be skipped, so the rest of that
// segment is lost and logged. What is written afterwards, to a new segment, is
// not.
func TestBrokenFraming(t *testing.T) {
	dir, k, clk := t.TempDir(), key(t), clock.NewFake(t0)
	p, size := fiveRecords(t, dir, k, clk)
	bad := make([]byte, 4)
	binary.BigEndian.PutUint32(bad, 0xffffffff)
	patch(t, p, headerSize+2*size, bad) // record 2's length field

	var logs bytes.Buffer
	b := open(t, dir, k, clk, logTo(&logs))
	if b.Depth() != 2 || b.Corrupt() == 0 || !strings.Contains(logs.String(), "level=ERROR") {
		t.Fatalf("depth %d, corrupt %d, logged %s", b.Depth(), b.Corrupt(), logs.String())
	}
	mustEnqueue(t, b, obs(5), obs(6))
	_ = b.Close()
	b = open(t, dir, k, clk, nil)
	core := newCore(t)
	flush(t, b, noRetry(core, clk), 0)
	if got, want := paths(t, core), append(wantPaths(2, 0), wantPaths(2, 5)...); !equal(got, want) {
		t.Fatalf("replayed %v, want %v", got, want)
	}
}

// TestFirstRecordCorruptIsNotAWrongKey: a damaged first record followed by
// valid ones is skipped; only a log where nothing authenticates is a wrong
// key.
func TestFirstRecordCorruptIsNotAWrongKey(t *testing.T) {
	dir, k, clk := t.TempDir(), key(t), clock.NewFake(t0)
	p, _ := fiveRecords(t, dir, k, clk)
	patch(t, p, headerSize+30, []byte{0xff, 0x00, 0xff})
	b := open(t, dir, k, clk, nil)
	if b.Depth() != 4 || b.Corrupt() != 1 {
		t.Fatalf("depth %d, corrupt %d", b.Depth(), b.Corrupt())
	}
	_ = b.Close()
	if _, err := buffer.Open(buffer.Options{Dir: dir, Policy: privacy.Full(), Key: key(t), Clock: clk}); err == nil || !strings.Contains(err.Error(), "wrong buffer key") {
		t.Fatalf("wrong key: %v", err)
	}
}

// TestEnqueueRefusesPrivateKeyMaterial: an observation with PEM private-key
// armour in a field is refused and nothing of the call is written.
func TestEnqueueRefusesPrivateKeyMaterial(t *testing.T) {
	dir, k, clk := t.TempDir(), key(t), clock.NewFake(t0)
	b := open(t, dir, k, clk, nil)
	// The armour is assembled at run time so that the source holds no
	// key-shaped literal for secret scanners to flag.
	for _, kind := range []string{"", "RSA ", "ENCRYPTED ", "OPENSSH "} {
		armour := "-----BEGIN " + kind + "PRIVATE" + " KEY-----"
		bad := obs(1)
		bad.Target.Path = "/opt/app/" + armour + "\nMIIEvQ..."
		err := b.Enqueue(context.Background(), []submit.Observation{obs(0), bad})
		if !errors.Is(err, submit.ErrPrivateKeyMaterial) || !strings.Contains(err.Error(), "observation 1") || strings.Contains(err.Error(), "MIIE") {
			t.Fatalf("%s: err %v", armour, err)
		}
	}
	if b.Depth() != 0 {
		t.Fatalf("depth %d after refused calls", b.Depth())
	}
	if n := len(contentWithoutReserve(t, dir)); n != 0 {
		t.Fatalf("%d bytes written", n)
	}
}

// TestEnqueueRefusesPrivateKeyMaterialInServedChain: armour placed
// directly in the []byte-typed ServedChain field is refused too, not only
// when it is in a string field (SENT-1). JSON base64-encodes ServedChain,
// which would hide literal armour from a scan of the marshalled JSON.
func TestEnqueueRefusesPrivateKeyMaterialInServedChain(t *testing.T) {
	dir, k, clk := t.TempDir(), key(t), clock.NewFake(t0)
	b := open(t, dir, k, clk, nil)
	bad := obs(1)
	bad.ServedChain = [][]byte{[]byte("-----BEGIN PRIVATE KEY-----")}
	err := b.Enqueue(context.Background(), []submit.Observation{obs(0), bad})
	if !errors.Is(err, submit.ErrPrivateKeyMaterial) || !strings.Contains(err.Error(), "observation 1") {
		t.Fatalf("err %v", err)
	}
	if b.Depth() != 0 {
		t.Fatalf("depth %d after refused call", b.Depth())
	}
	if n := len(contentWithoutReserve(t, dir)); n != 0 {
		t.Fatalf("%d bytes written", n)
	}
}

// TestOptionsNeverShowTheKey: options are the kind of value that ends up in
// an error or a debug line.
func TestOptionsNeverShowTheKey(t *testing.T) {
	k := credential.NewSecret(strings.Repeat("\x2a\x17", buffer.KeySize/2))
	o := buffer.Options{Dir: t.TempDir(), Policy: privacy.Full(), Key: k, Clock: clock.NewFake(t0)}
	b, err := buffer.Open(o)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%d"} {
		for _, v := range []any{o, &o, struct{ o buffer.Options }{o}} {
			out := fmt.Sprintf(verb, v)
			for _, leak := range []string{"42 23 42 23", "2a172a17", "0x2a, 0x17", "*\x17*\x17", `*\x17*\x17`} {
				if strings.Contains(out, leak) {
					t.Errorf("%s shows the key: %q", verb, out)
				}
			}
		}
	}
}
