package buffer

import (
	"bytes"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/fsutil/powerloss"
)

// TestRewriteWithoutRoom: a key change that cannot copy a segment for lack of
// room leaves the old segment in use, the buffer open and working, and a later
// start with room finishes it.
func TestRewriteWithoutRoom(t *testing.T) {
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

// TestRoomForCountsTheCopy: what stays free is counted after the copy.
func TestRoomForCountsTheCopy(t *testing.T) {
	fs := &fakeSpace{total: 1 << 40, known: true}
	b := &Buffer{opts: Options{FreeSpace: fs.space}}
	for _, c := range []struct {
		free uint64
		want error
	}{{rewriteFree + 999, ErrNoRoom}, {rewriteFree + 1000, nil}} {
		fs.free = c.free
		if err := b.roomFor(1000); !errors.Is(err, c.want) {
			t.Fatalf("%d free: %v", c.free, err)
		}
	}
}
