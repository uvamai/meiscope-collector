package buffer

import (
	"bytes"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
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

// TestReserveComesBackOnAFullDisk: on a disk that has room only once the
// delivered segment is gone, the position is written with the reserve, the
// segment is deleted, and the reserve comes back before the next position.
func TestReserveComesBackOnAFullDisk(t *testing.T) {
	d := powerloss.New()
	fs := &fakeSpace{free: 10 << 30, total: 1 << 40, known: true}
	o := options(d, &bytes.Buffer{})
	o.FreeSpace = fs.space
	b, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	reserve := filepath.Join(dirOnDisk, reserveName)

	state := struct {
		position bool // the next position write fails
		segments int  // delivered segments not deleted yet
	}{}
	d.Hook = func(op, name string) error {
		switch {
		case op == "rename" && path.Base(name) == positionName && state.position:
			state.position = false
			return syscall.ENOSPC
		case op == "write" && strings.Contains(name, ".reserve-") && state.segments > 0:
			return syscall.ENOSPC
		case op == "remove" && strings.HasSuffix(name, segmentSuffix):
			state.segments--
		}
		return nil
	}

	flush := func(from int) {
		t.Helper()
		state.position = true
		state.segments = 1
		if err := b.Enqueue(ctx, numbered(from, 2)); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Flush(ctx, &core{calls: 1}, 2); err != nil {
			t.Fatal(err)
		}
		if _, ok := d.Files()[reserve]; !ok {
			t.Fatalf("the reserve did not come back after position %d", from)
		}
	}
	flush(0)
	flush(2)
}

// TestReserveNotRewrittenWhenPresent: a start writes the reserve only when it
// is missing or has the wrong size.
func TestReserveNotRewrittenWhenPresent(t *testing.T) {
	d := powerloss.New()
	fs := &fakeSpace{free: 10 << 30, total: 1 << 40, known: true}
	o := options(d, &bytes.Buffer{})
	o.FreeSpace = fs.space
	b, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	reserve := filepath.Join(dirOnDisk, reserveName)
	before := d.Files()[reserve]
	_ = b.Close()

	writes := 0
	d.Hook = func(op, name string) error {
		if op == "write" && strings.Contains(name, ".reserve-") {
			writes++
		}
		return nil
	}
	o2 := options(d, &bytes.Buffer{})
	o2.FreeSpace = fs.space
	if _, err := Open(o2); err != nil {
		t.Fatal(err)
	}
	d.Hook = nil
	if writes != 0 || !bytes.Equal(before, d.Files()[reserve]) {
		t.Fatalf("the reserve was written %d times", writes)
	}

	// A wrong size is written again.
	d.Put(reserve, []byte("short"))
	if _, err := Open(o2); err != nil {
		t.Fatal(err)
	}
	if got := d.Files()[reserve]; len(got) != fsutil.ReserveSize {
		t.Fatalf("reserve has %d bytes", len(got))
	}
}

// TestReserveNeverStopsTheBuffer: a reserve that cannot be read or written is
// logged once, the buffer works, and the reserve is written when that is
// possible again.
func TestReserveNeverStopsTheBuffer(t *testing.T) {
	d := powerloss.New()
	var log bytes.Buffer
	o := options(d, &log)
	o.Log = slog.New(slog.NewTextHandler(&log, nil))
	fs := &fakeSpace{free: 10 << 30, total: 1 << 40, known: true}
	o.FreeSpace = fs.space
	d.Hook = func(op, name string) error {
		if (op == "open" || op == "write") && strings.Contains(path.Base(name), reserveName) {
			return syscall.EACCES
		}
		return nil
	}
	b, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if err := b.Enqueue(ctx, numbered(i, 1)); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(log.String(), "reserve file is missing"); n != 1 {
		t.Fatalf("logged %d times: %s", n, log.String())
	}
	d.Hook = nil
	if err := b.Enqueue(ctx, numbered(3, 1)); err != nil {
		t.Fatal(err)
	}
	if got := d.Files()[filepath.Join(dirOnDisk, reserveName)]; len(got) != fsutil.ReserveSize {
		t.Fatalf("reserve has %d bytes", len(got))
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
