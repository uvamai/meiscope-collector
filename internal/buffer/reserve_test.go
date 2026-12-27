package buffer

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/fsutil/powerloss"
)

// TestReserveFreesSpaceForThePosition: when the position cannot be written
// because the disk is full, the reserve is removed, the write is tried once
// more, delivered data goes away, and the reserve comes back.
func TestReserveFreesSpaceForThePosition(t *testing.T) {
	d := powerloss.New()
	fs := &fakeSpace{free: 10 << 30, total: 1 << 40, known: true}
	o := options(d, &bytes.Buffer{})
	o.FreeSpace = fs.space
	b, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	reserve := filepath.Join(dirOnDisk, reserveName)
	if _, ok := d.Files()[reserve]; !ok {
		t.Fatal("no reserve file")
	}
	if err := b.Enqueue(ctx, numbered(0, 2)); err != nil {
		t.Fatal(err)
	}
	removed, injected := false, false
	d.Hook = func(op, name string) error {
		if op == "remove" && path.Base(name) == reserveName {
			removed = true
		}
		if !injected && op == "rename" && path.Base(name) == positionName {
			injected = true
			return syscall.ENOSPC
		}
		return nil
	}
	if _, err := b.Flush(ctx, &core{calls: 1}, 2); err != nil {
		t.Fatal(err)
	}
	if !removed {
		t.Fatal("the reserve was not removed")
	}
	if b.Depth() != 0 {
		t.Fatalf("depth %d", b.Depth())
	}
	if _, ok := d.Files()[reserve]; !ok {
		t.Fatal("the reserve was not written again")
	}
	for name := range d.Files() {
		if strings.HasSuffix(name, segmentSuffix) {
			t.Fatalf("%s was not deleted", name)
		}
	}
}

// reserveLoss runs the reserve dance and cuts the power at its n-th operation;
// after recovery nothing is lost or taken for damage.
func reserveLoss(n int, seed uint64) (over bool, _ error) {
	r := rand.New(rand.NewPCG(uint64(n), seed)) //nolint:gosec // reproducible on purpose
	d, c := powerloss.New(), &core{}
	fs := &fakeSpace{free: 1 << 40, total: 1 << 40, known: true}
	o := options(d, &bytes.Buffer{})
	o.FreeSpace = fs.space
	d.LoseAt(n)
	safe := []int{}
	if b, err := Open(o); err == nil {
		if err := b.Enqueue(ctx, numbered(0, 2)); err == nil {
			safe = []int{0, 1}
		}
		injected := false
		d.Hook = func(op, name string) error {
			if !injected && op == "rename" && path.Base(name) == positionName {
				injected = true
				return syscall.ENOSPC
			}
			return nil
		}
		c.calls = 1
		_, _ = b.Flush(ctx, c, 2)
	}
	over = !d.Lost()
	d = d.After(r)
	var log bytes.Buffer
	o2 := options(d, &log)
	o2.FreeSpace = fs.space
	b, err := Open(o2)
	if err != nil {
		return over, err
	}
	if b.Corrupt() != 0 || log.Len() != 0 {
		return over, fmt.Errorf("a power loss was taken for damage: %d, %s", b.Corrupt(), log.String())
	}
	if err := drain(b, c); err != nil {
		return over, err
	}
	for _, i := range safe {
		if !c.has(i) {
			return over, fmt.Errorf("observation %d is lost", i)
		}
	}
	return over, nil
}

// TestReservePowerLoss: wherever the power goes while the reserve is written or
// deleted, nothing is lost and the reserve is written again.
func TestReservePowerLoss(t *testing.T) {
	n := 1
	for over := false; !over; n++ {
		for seed := range uint64(5) {
			var err error
			if over, err = reserveLoss(n, seed); err != nil {
				t.Fatalf("operation %d, seed %d: %v", n, seed, err)
			}
		}
	}
	if n < 20 {
		t.Fatalf("only %d operations", n)
	}
}
