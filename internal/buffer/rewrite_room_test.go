package buffer

import (
	"bytes"
	"errors"
	"slices"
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
	if err := b.Rekey(); !errors.Is(err, errNoRoom) {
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
