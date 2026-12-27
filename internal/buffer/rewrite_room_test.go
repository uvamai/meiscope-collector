package buffer

import (
	"bytes"
	"errors"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/fsutil/powerloss"
)

// TestRewriteWithoutRoom: a key change that cannot copy a segment for lack of
// room leaves the old segment in use, the buffer open and working, and a later
// start with room finishes it.
func TestRewriteWithoutRoom(t *testing.T) {
	needOwnKeys(t)
	d, clk := powerloss.New(), newClock()
	fs := &fakeSpace{free: 10 << 30, total: 1 << 40, known: true}
	o := ownKeys(d, clk, &bytes.Buffer{})
	o.FreeSpace = fs.space
	b, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Enqueue(ctx, numbered(0, 3)); err != nil {
		t.Fatal(err)
	}

	fs.free = 50 << 20
	if err := b.Rekey(); !errors.Is(err, ErrNoRoom) {
		t.Fatalf("rekey: %v", err)
	}
	if b.closed {
		t.Fatal("the buffer is closed")
	}
	if b.Depth() != 3 {
		t.Fatalf("depth %d", b.Depth())
	}
	if k := keysOn(d); !slices.Equal(k, []string{"key-1", "key-2"}) {
		t.Fatalf("keys %v", k)
	}

	// The old segment is still readable, and the buffer works.
	c := &core{}
	if err := drain(b, c); err != nil || !slices.Equal(c.got, []int{0, 1, 2}) {
		t.Fatalf("%v, delivered %v", err, c.got)
	}

	// A later start with room finishes the change.
	fs.free = 10 << 30
	o2 := ownKeys(d, clk, &bytes.Buffer{})
	o2.FreeSpace = fs.space
	if _, err := Open(o2); err != nil {
		t.Fatal(err)
	}
	if k := keysOn(d); !slices.Equal(k, []string{"key-2"}) {
		t.Fatalf("keys %v", k)
	}
}

// TestRekeyWithoutRoom: Rekey reports ErrNoRoom, says the old key is kept, and
// a further Rekey on a full disk finishes the unfinished change instead of
// making another key.
func TestRekeyWithoutRoom(t *testing.T) {
	needOwnKeys(t)
	d, clk := powerloss.New(), newClock()
	fs := &fakeSpace{free: 10 << 30, total: 1 << 40, known: true}
	o := ownKeys(d, clk, &bytes.Buffer{})
	o.FreeSpace = fs.space
	b, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Enqueue(ctx, numbered(0, 3)); err != nil {
		t.Fatal(err)
	}

	fs.free = 50 << 20
	err = b.Rekey()
	if !errors.Is(err, ErrNoRoom) {
		t.Fatalf("rekey: %v", err)
	}
	if strings.Contains(err.Error(), "current key stays in use") {
		t.Fatalf("wrong text: %v", err)
	}
	if !strings.Contains(err.Error(), "old key") {
		t.Fatalf("the old key is not mentioned: %v", err)
	}
	if k := keysOn(d); !slices.Equal(k, []string{"key-1", "key-2"}) {
		t.Fatalf("keys %v", k)
	}

	if err := b.Rekey(); !errors.Is(err, ErrNoRoom) {
		t.Fatalf("second rekey: %v", err)
	}
	if k := keysOn(d); !slices.Equal(k, []string{"key-1", "key-2"}) {
		t.Fatalf("a further rekey made a key: %v", k)
	}

	// With room, Rekey ends with a key that nothing before it was under.
	fs.free = 10 << 30
	if err := b.Rekey(); err != nil {
		t.Fatal(err)
	}
	if k := keysOn(d); !slices.Equal(k, []string{"key-3"}) {
		t.Fatalf("keys %v", k)
	}
	c := &core{}
	if err := drain(b, c); err != nil || !slices.Equal(c.got, []int{0, 1, 2}) {
		t.Fatalf("%v, delivered %v", err, c.got)
	}
}

// TestStartLogsWhenKeyChangeWaits: a start that finds an unfinished key change
// with no room logs that it waits for free space.
func TestStartLogsWhenKeyChangeWaits(t *testing.T) {
	needOwnKeys(t)
	d, clk := powerloss.New(), newClock()
	fs := &fakeSpace{free: 10 << 30, total: 1 << 40, known: true}
	o := ownKeys(d, clk, &bytes.Buffer{})
	o.FreeSpace = fs.space
	b, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Enqueue(ctx, numbered(0, 3)); err != nil {
		t.Fatal(err)
	}
	fs.free = 50 << 20
	if err := b.Rekey(); !errors.Is(err, ErrNoRoom) {
		t.Fatal(err)
	}
	_ = b.Close()

	var log bytes.Buffer
	o2 := ownKeys(d, clk, &log)
	o2.FreeSpace = fs.space
	o2.Log = slog.New(slog.NewTextHandler(&log, nil))
	if _, err := Open(o2); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "waits for free space") {
		t.Fatalf("not logged: %s", log.String())
	}
}

// waiting returns a buffer with observations 0 to 2 whose key change waits for
// space.
func waiting(t *testing.T) (*powerloss.Disk, *fakeSpace, *Buffer, Options) {
	t.Helper()
	d := powerloss.New()
	fs := &fakeSpace{free: 10 << 30, total: 1 << 40, known: true}
	o := ownKeys(d, newClock(), &bytes.Buffer{})
	o.FreeSpace = fs.space
	b, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Enqueue(ctx, numbered(0, 3)); err != nil {
		t.Fatal(err)
	}
	if b.KeyChangePending() {
		t.Fatal("a change waits before there was one")
	}
	fs.free = 50 << 20
	if err := b.Rekey(); !errors.Is(err, ErrNoRoom) || !b.KeyChangePending() {
		t.Fatalf("%v, waiting %t", err, b.KeyChangePending())
	}
	return d, fs, b, o
}

// TestFinishRekey: a change that waits goes on without a start and without
// another key, once there is room. New observations are never under the old key.
func TestFinishRekey(t *testing.T) {
	needOwnKeys(t)
	d, fs, b, _ := waiting(t)
	if err := b.FinishRekey(); !errors.Is(err, ErrNoRoom) || !b.KeyChangePending() {
		t.Fatalf("without room: %v", err)
	}
	fs.free = 600 << 20 // takes new data
	if err := b.Enqueue(ctx, numbered(3, 2)); err != nil {
		t.Fatal(err)
	}
	if len(b.segs) != 2 || b.segs[0].key != 1 || b.segs[0].end != 4 || b.segs[1].key != 2 {
		t.Fatalf("segments under other keys: %+v", b.segs)
	}
	for range 2 { // the second time there is nothing to do
		if err := b.FinishRekey(); err != nil || b.KeyChangePending() || !slices.Equal(keysOn(d), []string{"key-2"}) {
			t.Fatalf("with room: %v, keys %v", err, keysOn(d))
		}
	}
	c := &core{ordered: true}
	if err := drain(b, c); err != nil || !slices.Equal(c.got, []int{0, 1, 2, 3, 4}) {
		t.Fatalf("%v, delivered %v", err, c.got)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if err := b.FinishRekey(); !errors.Is(err, errClosed) {
		t.Fatalf("after Close: %v", err)
	}
}

// TestDeliveryEndsAKeyChange: when what was under the old key is delivered, the
// old key goes, also on a full disk.
func TestDeliveryEndsAKeyChange(t *testing.T) {
	needOwnKeys(t)
	d, fs, b, _ := waiting(t)
	fs.free = 600 << 20
	if err := b.Enqueue(ctx, numbered(3, 2)); err != nil {
		t.Fatal(err)
	}
	fs.free = 0
	fullFor(d, errFull, ".")
	var log bytes.Buffer
	b.opts.Log = slog.New(slog.NewTextHandler(&log, nil))
	c := &core{calls: 1}
	_, _ = b.Flush(ctx, c, 2)
	if !b.KeyChangePending() {
		t.Fatal("the old key is gone, but one observation needs it")
	}
	if log.Len() > 0 {
		t.Fatalf("not tried before there is a reason: %s", log.String())
	}
	c.calls = 1
	_, _ = b.Flush(ctx, c, 1)
	if b.KeyChangePending() || !slices.Equal(keysOn(d), []string{"key-2"}) || b.Depth() != 2 {
		t.Fatalf("keys %v, depth %d", keysOn(d), b.Depth())
	}
	if err := drain(b, c); err != nil || !slices.Equal(c.got, []int{0, 1, 2, 3, 4}) {
		t.Fatalf("%v, delivered %v", err, c.got)
	}
}

// TestALossAtTheStartKeepsTheOldKey: a start that passes a loss in one stream
// writes a position before the others are loaded. The old key stays for them.
func TestALossAtTheStartKeepsTheOldKey(t *testing.T) {
	needOwnKeys(t)
	d, fs, b, o := waiting(t) // main is under the old key
	fs.free = 600 << 20
	ct, err := b.Named("ct") // loaded before main
	if err == nil {
		err = ct.Enqueue(ctx, numbered(3, 3))
	}
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dirOnDisk, "ct", segmentName(1))
	raw := d.Files()[name]
	raw[ct.pending[0].off+nonceSize] ^= 1
	d.Put(name, raw)
	fs.free = 0
	for i := range 2 {
		if err := b.Close(); err != nil {
			t.Fatal(err)
		}
		if b, err = Open(o); err != nil {
			t.Fatal(err)
		}
		if ct, err = b.Named("ct"); err != nil {
			t.Fatal(err)
		}
		if ct.Corrupt() != 1-i || !slices.Equal(keysOn(d), []string{"key-1", "key-2"}) {
			t.Fatalf("start %d: corrupt %d, keys %v", i, ct.Corrupt(), keysOn(d))
		}
	}
	c := &core{}
	if err := drain(b, c); err != nil {
		t.Fatal(err)
	}
	if slices.Sort(c.got); !slices.Equal(c.got, []int{0, 1, 2, 4, 5}) || !slices.Equal(keysOn(d), []string{"key-2"}) {
		t.Fatalf("delivered %v, keys %v", c.got, keysOn(d))
	}
}

// TestDiskFullDuringTheCopy: the disk had room, or it was not known, and got
// full while a segment was copied. The buffer works on, and a start on the full
// disk opens it too.
func TestDiskFullDuringTheCopy(t *testing.T) {
	needOwnKeys(t)
	for _, known := range []bool{true, false} {
		d := powerloss.New()
		fs := &fakeSpace{free: 10 << 30, total: 1 << 40, known: known}
		o := ownKeys(d, newClock(), &bytes.Buffer{})
		o.FreeSpace = fs.space
		b, err := Open(o)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Enqueue(ctx, numbered(0, 3)); err != nil {
			t.Fatal(err)
		}
		fullFor(d, errFull, "."+segmentName(1))
		if err := b.Rekey(); !errors.Is(err, ErrNoRoom) || b.closed || !b.KeyChangePending() {
			t.Fatalf("%v, closed %t", err, b.closed)
		}
		c := &core{calls: 1}
		if _, _ = b.Flush(ctx, c, 1); len(c.got) != 1 {
			t.Fatalf("delivered %v", c.got)
		}
		if err := b.Close(); err != nil {
			t.Fatal(err)
		}
		if b, err = Open(o); err != nil || !b.KeyChangePending() || b.Depth() != 2 {
			t.Fatalf("start on the full disk: %v", err)
		}
		d.Hook = nil
		if err := b.FinishRekey(); err != nil || !slices.Equal(keysOn(d), []string{"key-2"}) {
			t.Fatalf("%v, keys %v", err, keysOn(d))
		}
		if err := drain(b, c); err != nil || !slices.Equal(c.got, []int{0, 1, 2}) {
			t.Fatalf("%v, delivered %v", err, c.got)
		}
	}
}

// TestRoomForCountsTheCopy: what stays free is counted after the copy.
func TestRoomForCountsTheCopy(t *testing.T) {
	fs := &fakeSpace{known: true}
	b := &Buffer{opts: Options{FreeSpace: fs.space}}
	for _, c := range []struct {
		total, free uint64
		want        error
	}{
		{1 << 40, 64<<20 + 999, ErrNoRoom},
		{1 << 40, 64<<20 + 1000, nil},
		{160 << 20, 10<<20 + 999, ErrNoRoom},
		{160 << 20, 10<<20 + 1000, nil},
	} {
		fs.total, fs.free = c.total, c.free
		if err := b.roomFor(1000); !errors.Is(err, c.want) {
			t.Fatalf("%d of %d free: %v", c.free, c.total, err)
		}
	}
}
