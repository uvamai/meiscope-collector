package buffer

import (
	"bytes"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/fsutil/powerloss"
)

// fakeSpace is a replaceable FreeSpace for the tests.
type fakeSpace struct {
	free, total uint64
	known       bool
}

func (f *fakeSpace) space(string) (uint64, uint64, bool) {
	return f.free, f.total, f.known
}

func TestDiskLowLimit(t *testing.T) {
	mib := uint64(1 << 20)
	for _, c := range []struct {
		name  string
		total uint64
		want  uint64
	}{
		{"a large disk is capped at 512 MiB", 1 << 40, 512 * mib},
		{"eleven GiB are capped at 512 MiB", 11 << 30, 512 * mib},
		{"two GiB uses the floor", 2 << 30, 128 * mib},
		{"half a GiB: the floor is a quarter of it", 512 * mib, 128 * mib},
		{"a small volume keeps a quarter free", 100 * mib, 25 * mib},
		{"four GiB are five percent", 4000 * mib, 200 * mib},
	} {
		if got := diskLowLimit(c.total); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

// TestEnqueueRefusesWhenDiskLow: Enqueue refuses just below the limit and takes
// data just above, on a large disk and on a small one.
func TestEnqueueRefusesWhenDiskLow(t *testing.T) {
	mib := uint64(1 << 20)
	for _, c := range []struct {
		name  string
		total uint64
		limit uint64
	}{
		{"a large disk", 1 << 40, 512 * mib},
		{"a small disk", 2 << 30, 128 * mib},
		{"a small volume", 100 * mib, 25 * mib},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, free := range []uint64{c.limit - 1, c.limit} {
				d := powerloss.New()
				fs := &fakeSpace{free: free, total: c.total, known: true}
				o := options(d, &bytes.Buffer{})
				o.FreeSpace = fs.space
				b, err := Open(o)
				if err != nil {
					t.Fatal(err)
				}
				err = b.Enqueue(ctx, numbered(0, 1))
				if free < c.limit {
					if !errors.Is(err, ErrDiskLow) || b.Depth() != 0 {
						t.Fatalf("free %d: %v, depth %d", free, err, b.Depth())
					}
				} else if err != nil || b.Depth() != 1 {
					t.Fatalf("free %d: %v, depth %d", free, err, b.Depth())
				}
			}
		})
	}
}

// TestEnqueueWhenFreeSpaceUnknown: with an unknown free space the buffer takes
// data and logs it once.
func TestEnqueueWhenFreeSpaceUnknown(t *testing.T) {
	d := powerloss.New()
	fs := &fakeSpace{known: false}
	var log bytes.Buffer
	o := options(d, &log)
	o.FreeSpace = fs.space
	o.Log = slog.New(slog.NewTextHandler(&log, nil))
	b, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		if err := b.Enqueue(ctx, numbered(i, 1)); err != nil {
			t.Fatalf("%d: %v", i, err)
		}
	}
	if n := strings.Count(log.String(), "not known"); n != 1 {
		t.Fatalf("%d logs about the unknown free space: %s", n, log.String())
	}
}

// TestEnqueueWhenSpaceComesBack: a refusal drops nothing, and the data goes in,
// in order, once the space is back.
func TestEnqueueWhenSpaceComesBack(t *testing.T) {
	d := powerloss.New()
	fs := &fakeSpace{free: 10 << 30, total: 1 << 40, known: true}
	o := options(d, &bytes.Buffer{})
	o.FreeSpace = fs.space
	b, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Enqueue(ctx, numbered(0, 2)); err != nil {
		t.Fatal(err)
	}
	fs.free = 100 << 20
	if err := b.Enqueue(ctx, numbered(2, 1)); !errors.Is(err, ErrDiskLow) {
		t.Fatalf("low: %v", err)
	}
	if b.Depth() != 2 {
		t.Fatalf("depth %d after a refused call", b.Depth())
	}
	fs.free = 10 << 30
	if err := b.Enqueue(ctx, numbered(2, 1)); err != nil {
		t.Fatalf("space back: %v", err)
	}
	c := &core{}
	if err := drain(b, c); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.got, []int{0, 1, 2}) {
		t.Fatalf("delivered %v", c.got)
	}
}

// TestEnqueueExpiresBeforeCheckingDisk: Enqueue drops expired data before it
// looks at the free space, so the next call is accepted once there is room.
func TestEnqueueExpiresBeforeCheckingDisk(t *testing.T) {
	d := powerloss.New()
	clk := newClock()
	fs := &fakeSpace{free: 10 << 30, total: 1 << 40, known: true}
	o := options(d, &bytes.Buffer{})
	o.Clock = clk
	o.MaxAge = time.Hour
	o.FreeSpace = fs.space
	b, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Enqueue(ctx, numbered(0, 1)); err != nil {
		t.Fatal(err)
	}

	clk.Advance(2 * time.Hour) // the observation is expired
	fs.free = 100 << 20        // the disk is low

	if err := b.Enqueue(ctx, numbered(1, 1)); !errors.Is(err, ErrDiskLow) {
		t.Fatalf("low disk: %v", err)
	}
	if b.Expired() != 1 || b.Depth() != 0 {
		t.Fatalf("expired %d, depth %d", b.Expired(), b.Depth())
	}

	fs.free = 10 << 30
	if err := b.Enqueue(ctx, numbered(1, 1)); err != nil {
		t.Fatalf("space back: %v", err)
	}
	if b.Depth() != 1 {
		t.Fatalf("depth %d", b.Depth())
	}
}
