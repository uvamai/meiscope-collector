package buffer

import (
	"path"
	"strings"
	"syscall"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/fsutil/powerloss"
)

// TestDeliveredSegmentsThatCannotBeDeleted: each deletion may wait for others
// to close the file, so after the first one that fails the rest is left for the
// next time. Then all of them go, and their space is free again.
func TestDeliveredSegmentsThatCannotBeDeleted(t *testing.T) {
	d := powerloss.New()
	b, _ := mustOpen(t, d)
	for i := range 40 {
		if err := b.Enqueue(ctx, numbered(i, 1)); err != nil {
			t.Fatal(err)
		}
	}
	segments := func() (n int) {
		for name := range d.Files() {
			if strings.HasSuffix(name, segmentSuffix) {
				n++
			}
		}
		return n
	}
	before, used := segments(), b.used[0]
	if before < 3 {
		t.Fatalf("%d segments", before)
	}
	tried := 0
	d.Hook = func(op, name string) error {
		if op == "remove" && strings.HasSuffix(path.Base(name), segmentSuffix) {
			tried++
			return syscall.EACCES
		}
		return nil
	}
	if _, err := b.Flush(ctx, &core{calls: 9}, 0); err != nil {
		t.Fatal(err)
	}
	if tried != 1 || segments() != before || b.Depth() != 0 || b.used[0] != used {
		t.Fatalf("tried %d times, %d segments of %d, %d wait, %d bytes of %d", tried, segments(), before, b.Depth(), b.used[0], used)
	}
	d.Hook = nil
	if err := b.Enqueue(ctx, numbered(40, 1)); err != nil {
		t.Fatal(err)
	}
	if segments() != 1 || b.used[0] >= used {
		t.Fatalf("%d segments, %d bytes of %d", segments(), b.used[0], used)
	}
}
