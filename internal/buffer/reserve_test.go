package buffer

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/fsutil/powerloss"
)

// errFull is what the system says when a disk is full.
var errFull = func() syscall.Errno {
	if runtime.GOOS == "windows" {
		return 112 // ERROR_DISK_FULL
	}
	return syscall.ENOSPC
}()

// fullFor lets every new file whose name begins with one of prefixes fail for
// lack of space, as on a disk where nothing is free. It returns how often.
func fullFor(d *powerloss.Disk, why error, prefixes ...string) *int {
	n := new(int)
	d.Hook = func(op, name string) error {
		for _, p := range prefixes {
			if op == "write" && strings.HasPrefix(path.Base(name), p) {
				*n++
				return why
			}
		}
		return nil
	}
	return n
}

// onlyReserve says what is wrong with the reserve and the names beside it.
func onlyReserve(d *powerloss.Disk) error {
	files := d.Files()
	r, ok := files[path.Join(dirOnDisk, reserveName)]
	if !ok || len(r) != headerSize {
		return fmt.Errorf("the reserve has %d bytes", len(r))
	}
	if bytes.HasPrefix(r, fsutil.Stamp(positionText, formatNumber)) {
		return errors.New("the reserve still holds a position")
	}
	for name, content := range files {
		if strings.HasPrefix(path.Base(name), ".") {
			return fmt.Errorf("%s is left behind", name)
		}
		if path.Base(name) == positionName && !bytes.HasPrefix(content, fsutil.Stamp(positionText, formatNumber)) {
			return fmt.Errorf("%s is no position", name)
		}
	}
	return nil
}

// TestDeliveryWithTheReserve: on a disk where no new file can be written, each
// position goes through the reserve, delivered data goes away, and the reserve
// is there again without anything new. A start in between changes nothing.
func TestDeliveryWithTheReserve(t *testing.T) {
	for _, why := range []error{errFull, syscall.EDQUOT} {
		if why == syscall.EDQUOT && runtime.GOOS == "windows" {
			continue
		}
		d := powerloss.New()
		b, _ := mustOpen(t, d)
		ct, err := b.Named("ct")
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(b.Enqueue(ctx, numbered(0, 20)), ct.Enqueue(ctx, numbered(20, 20))); err != nil {
			t.Fatal(err)
		}
		full := fullFor(d, why, ".position-", ".reserve-")
		c := &core{}
		for i := range 20 {
			if i == 10 {
				if err := b.Close(); err != nil {
					t.Fatal(err)
				}
				var log *bytes.Buffer
				if b, log = mustOpen(t, d); log.Len() > 0 {
					t.Fatal(log.String())
				}
				if ct, err = b.Named("ct"); err != nil {
					t.Fatal(err)
				}
			}
			for _, s := range []*Stream{b.Stream, ct} {
				c.calls = 1
				if _, err := s.Flush(ctx, c, 1); err != nil && s.Depth() != 19-i {
					t.Fatal(err)
				}
				if s.Depth() != 19-i {
					t.Fatalf("%d left after %d", s.Depth(), i+1)
				}
			}
			if err := onlyReserve(d); err != nil {
				t.Fatal(err)
			}
		}
		if len(segmentFiles(d)) > 0 || *full != 40 || len(c.got) != 40 {
			t.Fatalf("%d segments left, the disk was full %d times, delivered %v", len(segmentFiles(d)), *full, c.got)
		}
	}
}

// TestReserveIsForAFullDisk: another error, or one after the position got its
// name, does not touch the reserve.
func TestReserveIsForAFullDisk(t *testing.T) {
	for _, c := range []struct {
		op, name string
		why      error
	}{
		{"write", ".position-", syscall.EIO},
		{"create", ".position-", syscall.EACCES},
		{"syncdir", mainStream, errFull},
	} {
		d := powerloss.New()
		b, _ := mustOpen(t, d)
		if err := b.Enqueue(ctx, numbered(0, 2)); err != nil {
			t.Fatal(err)
		}
		d.Hook = func(op, name string) error {
			if path.Base(name) == reserveName {
				t.Errorf("%v at %s: %s of the reserve", c.why, c.op, op)
			}
			if op == c.op && strings.HasPrefix(path.Base(name), c.name) {
				return c.why
			}
			return nil
		}
		if _, err := b.Flush(ctx, &core{calls: 1}, 1); !errors.Is(err, c.why) || b.Depth() != 2 {
			t.Errorf("%v at %s: %v, depth %d", c.why, c.op, err, b.Depth())
		}
		d.Hook = nil
		if err := drain(b, &core{}); err != nil {
			t.Error(err)
		}
	}
}

// TestReserveThatIsAPosition: a crash can leave the name of the reserve on the
// file that already is the position. It is not written to.
func TestReserveThatIsAPosition(t *testing.T) {
	d := powerloss.New()
	b, _ := mustOpen(t, d)
	if err := b.Enqueue(ctx, numbered(0, 3)); err != nil {
		t.Fatal(err)
	}
	c := &core{calls: 1}
	_, _ = b.Flush(ctx, c, 1)
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	reserve, position := path.Join(dirOnDisk, reserveName), path.Join(dirOnDisk, mainStream, positionName)
	if err := errors.Join(d.Remove(reserve), d.Link(position, reserve)); err != nil {
		t.Fatal(err)
	}
	before := d.Files()[position]
	b, _ = mustOpen(t, d)
	if !bytes.Equal(before, d.Files()[position]) {
		t.Fatal("the position changed")
	}
	if err := onlyReserve(d); err != nil {
		t.Fatal(err)
	}
	fullFor(d, errFull, ".position-", ".reserve-")
	if err := drain(b, c); err != nil || !slices.Equal(c.got, []int{0, 1, 2}) {
		t.Fatalf("%v, delivered %v", err, c.got)
	}
}

// TestDeliveryBringsTheReserveBack: a start on a full disk finds no reserve;
// the space that delivery frees is used for it first.
func TestDeliveryBringsTheReserveBack(t *testing.T) {
	d := powerloss.New()
	b, _ := mustOpen(t, d)
	if err := errors.Join(b.Enqueue(ctx, numbered(0, 3)), b.Close(), d.Remove(path.Join(dirOnDisk, reserveName))); err != nil {
		t.Fatal(err)
	}
	fullFor(d, errFull, ".reserve-")
	b, _ = mustOpen(t, d)
	if !b.reserveMissing {
		t.Fatal("a reserve on a full disk")
	}
	d.Hook = nil
	_, _ = b.Flush(ctx, &core{calls: 1}, 1)
	if err := onlyReserve(d); err != nil {
		t.Fatal(err)
	}
}

// TestReserveAfterAFailedSwap: the disk is full, and a sync fails after the
// reserve got the name of the position. Later there is space for one write: the
// reserve comes back, and the next full disk is no problem.
func TestReserveAfterAFailedSwap(t *testing.T) {
	d := powerloss.New()
	b, _ := mustOpen(t, d)
	if err := b.Enqueue(ctx, numbered(0, 5)); err != nil {
		t.Fatal(err)
	}
	swapped := false
	d.Hook = func(op, name string) error {
		switch {
		case op == "write" && strings.HasPrefix(path.Base(name), ".position-"):
			return errFull
		case op == "rename" && path.Base(name) == positionName:
			swapped = true
		case op == "syncdir" && swapped:
			return syscall.EIO
		}
		return nil
	}
	c := &core{calls: 1}
	if _, err := b.Flush(ctx, c, 1); !errors.Is(err, syscall.EIO) || !swapped || b.Depth() != 5 {
		t.Fatalf("%v, swapped %t, depth %d", err, swapped, b.Depth())
	}
	d.Hook = nil
	c.calls = 1
	_, _ = b.Flush(ctx, c, 1)
	if n := len(d.Files()[path.Join(dirOnDisk, reserveName)]); n != headerSize || b.Depth() != 4 {
		t.Fatalf("the reserve has %d bytes, depth %d", n, b.Depth())
	}
	fullFor(d, errFull, ".position-", ".reserve-")
	if err := drain(b, c); err != nil || b.Depth() != 0 {
		t.Fatalf("%v, depth %d", err, b.Depth())
	}
	if err := onlyReserve(d); err != nil {
		t.Fatal(err)
	}
}

// TestDeletedReserve: somebody deletes the reserve while the buffer is open.
// A full disk then stops delivery; with space both go on.
func TestDeletedReserve(t *testing.T) {
	d := powerloss.New()
	b, _ := mustOpen(t, d)
	if err := errors.Join(b.Enqueue(ctx, numbered(0, 3)), d.Remove(path.Join(dirOnDisk, reserveName))); err != nil {
		t.Fatal(err)
	}
	fullFor(d, errFull, ".position-", ".reserve-")
	if _, err := b.Flush(ctx, &core{calls: 1}, 1); !errors.Is(err, errFull) || b.Depth() != 3 {
		t.Fatalf("%v, depth %d", err, b.Depth())
	}
	d.Hook = nil
	_, _ = b.Flush(ctx, &core{calls: 1}, 1)
	if err := onlyReserve(d); err != nil || b.Depth() != 2 {
		t.Fatalf("%v, depth %d", err, b.Depth())
	}
}

// TestClosedBufferWritesNoReserve: the directory may have another owner.
func TestClosedBufferWritesNoReserve(t *testing.T) {
	d := powerloss.New()
	fullFor(d, errFull, ".reserve-")
	b, _ := mustOpen(t, d)
	d.Hook = nil
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if err := b.Enqueue(ctx, numbered(0, 1)); !errors.Is(err, errClosed) {
		t.Fatal(err)
	}
	if n := len(d.Files()); !b.reserveMissing || n != 0 {
		t.Fatalf("%d files", n)
	}
}

// TestNewPositionAfterALostOne: it says what was delivered as far as that is
// known, so that the deleted segments are not taken for a loss.
func TestNewPositionAfterALostOne(t *testing.T) {
	d, names := segments(t)
	b, _ := mustOpen(t, d)
	first, _ := segmentNumber(path.Base(names[1]))
	_, _ = b.Flush(ctx, &core{calls: 1}, int(first)-1) //nolint:gosec // small
	if len(segmentFiles(d)) != len(names)-1 {
		t.Fatalf("%d segments left", len(segmentFiles(d)))
	}
	if err := errors.Join(b.Close(), d.Remove(path.Join(dirOnDisk, mainStream, positionName))); err != nil {
		t.Fatal(err)
	}
	b, _ = mustOpen(t, d)
	if err := errors.Join(b.Enqueue(ctx, numbered(50, 1)), b.Close()); err != nil {
		t.Fatal(err)
	}
	if b, log := mustOpen(t, d); b.Corrupt() != 0 || log.Len() > 0 {
		t.Fatalf("corrupt %d, %s", b.Corrupt(), log.String())
	}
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
	reserve := path.Join(dirOnDisk, reserveName)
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
	if got := d.Files()[reserve]; len(got) != headerSize {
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
	if got := d.Files()[path.Join(dirOnDisk, reserveName)]; len(got) != headerSize {
		t.Fatalf("reserve has %d bytes", len(got))
	}
}

// reserveLoss delivers from two streams on a full disk, changing the key in
// between, and cuts the power at the n-th operation; after recovery nothing is
// lost or taken for damage, and what was acknowledged is not sent again.
func reserveLoss(n int, seed uint64) (over bool, _ error) {
	r := rand.New(rand.NewPCG(uint64(n), seed)) //nolint:gosec // reproducible on purpose
	d, c, clk := powerloss.New(), &core{}, newClock()
	open := func(log *bytes.Buffer) (*Buffer, error) {
		if checksPrivate {
			return Open(ownKeys(d, clk, log))
		}
		return Open(options(d, log))
	}
	b, err := open(&bytes.Buffer{})
	if err != nil {
		return false, err
	}
	ct, err := b.Named("ct")
	if err != nil {
		return false, err
	}
	if err := errors.Join(b.Enqueue(ctx, numbered(0, 6)), ct.Enqueue(ctx, numbered(6, 6))); err != nil {
		return false, err
	}
	fullFor(d, errFull, ".position-", ".reserve-")
	d.LoseAt(n)
	for range 3 {
		for _, s := range []*Stream{b.Stream, ct} {
			c.calls = 1
			_, _ = s.Flush(ctx, c, 2)
		}
		if checksPrivate {
			_ = b.Rekey()
		}
	}
	over = !d.Lost()
	left := b.Depth() + ct.Depth()
	d = d.After(r)
	for _, full := range []bool{true, false} { // the first start is on the full disk as well
		if full {
			fullFor(d, errFull, ".position-", ".reserve-")
		} else {
			d.Hook = nil
		}
		var log bytes.Buffer
		if b, err = open(&log); err != nil {
			return over, err
		}
		if b.Corrupt() != 0 || !full && log.Len() != 0 || strings.Contains(log.String(), "damaged") {
			return over, fmt.Errorf("a power loss was taken for damage: %d, %s", b.Corrupt(), log.String())
		}
		if err := b.Close(); err != nil {
			return over, err
		}
	}
	if b, err = open(&bytes.Buffer{}); err != nil {
		return over, err
	}
	// A loss just before the reserve was cleared leaves the old position in it.
	if r := d.Files()[path.Join(dirOnDisk, reserveName)]; len(r) != headerSize {
		return over, fmt.Errorf("the reserve has %d bytes", len(r))
	}
	if ct, err = b.Named("ct"); err != nil {
		return over, err
	}
	if n := b.Depth() + ct.Depth(); n > left {
		return over, fmt.Errorf("%d wait, %d waited before the loss", n, left)
	}
	if err := drain(b, c); err != nil {
		return over, err
	}
	for i := range 12 {
		if !c.has(i) {
			return over, fmt.Errorf("observation %d is lost", i)
		}
	}
	return over, nil
}

// TestReservePowerLoss: wherever the power goes while positions are written
// with the reserve, nothing is lost and the reserve is there again.
func TestReservePowerLoss(t *testing.T) {
	n := 1
	for over := false; !over; n++ {
		for seed := range uint64(40) {
			var err error
			if over, err = reserveLoss(n, seed); err != nil {
				t.Fatalf("operation %d, seed %d: %v", n, seed, err)
			}
		}
	}
	if n < 60 {
		t.Fatalf("only %d operations", n)
	}
}

// TestPowerLossAfterAFullDisk: a call fills segments and fails, because the disk
// is full, and what it wrote is taken back. Wherever the power goes meanwhile,
// that is no damage.
func TestPowerLossAfterAFullDisk(t *testing.T) {
	n := 1
	for over := false; !over; n++ {
		for seed := range uint64(40) {
			d := powerloss.New()
			b, _ := mustOpen(t, d)
			if err := b.Enqueue(ctx, numbered(0, 3)); err != nil {
				t.Fatal(err)
			}
			creates := 0
			d.Hook = func(op, _ string) error {
				if op == "create" {
					if creates++; creates > 2 {
						return errFull
					}
				}
				return nil
			}
			d.LoseAt(n)
			if err := b.Enqueue(ctx, numbered(3, 45)); err == nil {
				t.Fatal("no error")
			}
			over = !d.Lost()
			b, log := mustOpen(t, d.After(rand.New(rand.NewPCG(uint64(n), seed)))) //nolint:gosec // reproducible on purpose
			if b.Corrupt() != 0 || b.Depth() < 3 {
				t.Fatalf("operation %d, seed %d: %d taken for damage, depth %d; %s", n, seed, b.Corrupt(), b.Depth(), log.String())
			}
		}
	}
	if n < 15 {
		t.Fatalf("only %d operations", n)
	}
}

// fullOS is the real disk, on which new positions and reserves find no room.
type fullOS struct{ fsutil.OS }

type fullFile struct{ fsutil.File }

func (fullFile) WriteAt([]byte, int64) (int, error) { return 0, errFull }

func (o fullOS) CreateTemp(dir, pattern string) (fsutil.File, string, error) {
	f, name, err := o.OS.CreateTemp(dir, pattern)
	if err == nil && (strings.HasPrefix(pattern, ".position-") || strings.HasPrefix(pattern, ".reserve-")) {
		return fullFile{f}, name, nil
	}
	return f, name, err
}

// TestTheReserveOnARealDisk: on the file system of this machine the buffer has
// a reserve, can swap it with the position, and sees when both names lead to
// the same file.
func TestTheReserveOnARealDisk(t *testing.T) {
	var log bytes.Buffer
	o := options(nil, &log)
	o.fs, o.Dir = fsutil.OS{}, t.TempDir()
	reserve, position := filepath.Join(o.Dir, reserveName), filepath.Join(o.Dir, mainStream, positionName)
	stamp := fsutil.Stamp(positionText, formatNumber)
	b, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Enqueue(ctx, numbered(0, 6)); err != nil {
		t.Fatal(err)
	}
	b.fs = fullOS{}
	c := &core{}
	for i := range 5 {
		c.calls = 1
		_, _ = b.Flush(ctx, c, 1)
		r, rerr := os.ReadFile(reserve)  //nolint:gosec // a file of the test
		p, perr := os.ReadFile(position) //nolint:gosec // a file of the test
		if err := errors.Join(rerr, perr); err != nil {
			t.Fatalf("%v; %s", err, log.String())
		}
		if b.Depth() != 5-i || len(r) != headerSize || bytes.HasPrefix(r, stamp) || !bytes.HasPrefix(p, stamp) {
			t.Fatalf("%d wait, want %d; a reserve of %d bytes; %s", b.Depth(), 5-i, len(r), log.String())
		}
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if b, err = Open(o); err != nil {
		t.Fatal(err)
	}
	if b.Depth() != 1 || b.reserveMissing {
		t.Fatalf("after a start %d wait, reserve missing: %t", b.Depth(), b.reserveMissing)
	}
	// As after a crash: one file with both names.
	if err := errors.Join(b.Close(), os.Remove(reserve), os.Link(position, reserve)); err != nil {
		t.Fatal(err)
	}
	o.fs = fullOS{} // no new reserve can be written
	if b, err = Open(o); err != nil {
		t.Fatal(err)
	}
	if !b.reserveMissing {
		t.Error("the position was taken for a reserve")
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
}
