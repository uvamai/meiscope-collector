package buffer

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math/rand/v2"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/fsutil/powerloss"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

func ownKeys(d *powerloss.Disk, clk clock.Clock, log *bytes.Buffer) Options {
	o := options(d, log)
	o.Key, o.OwnKeys, o.Clock = Options{}.Key, true, clk
	d.Now = clk.Now
	return o
}

func openOwn(t *testing.T, d *powerloss.Disk, clk clock.Clock) (*Buffer, *bytes.Buffer) {
	t.Helper()
	var log bytes.Buffer
	b, err := Open(ownKeys(d, clk, &log))
	if err != nil {
		t.Fatal(err)
	}
	return b, &log
}

func newClock() *clock.Fake { return clock.NewFake(time.Date(2026, 10, 24, 0, 0, 0, 0, time.UTC)) }

// keysOn returns the names of the key files, except those set aside.
func keysOn(d *powerloss.Disk) (names []string) {
	for name := range d.Files() {
		if path.Dir(filepath.ToSlash(name)) == dirOnDisk && strings.HasPrefix(path.Base(name), keyPrefix) {
			names = append(names, path.Base(name))
		}
	}
	slices.Sort(names)
	return names
}

const inFourParts = 40

// fourParts puts observations 0 to 39 into two streams and their held parts,
// each a segment of ten. The streams have a position.
func fourParts(b *Buffer) error { return fourPartsOf(b, numbered) }

func fourPartsOf(b *Buffer, collected func(from, n int) []submit.Observation) error {
	ct, err := b.Named("ct")
	if err != nil {
		return err
	}
	for i, s := range []*Stream{ct, b.Stream} {
		err = errors.Join(err, s.Enqueue(ctx, collected(20*i, 10)))
		if _, e := s.Flush(ctx, &core{off: true, calls: 1}, 0); e != nil {
			err = errors.Join(err, e)
		}
	}
	for i, s := range []*Stream{ct, b.Stream} {
		s.b.mu.Lock()
		err = errors.Join(err, s.append(collected(20*i+10, 10)))
		s.b.mu.Unlock()
	}
	return err
}

// complete opens the buffer and says what is wrong with it after a key change
// that may have been interrupted: everything must be there, under one key.
func complete(d *powerloss.Disk, clk clock.Clock, want int) error {
	var log bytes.Buffer
	b, err := Open(ownKeys(d, clk, &log))
	if err != nil {
		return err
	}
	if b.Corrupt() != 0 || log.Len() != 0 {
		return fmt.Errorf("taken for damage: %s", log.String())
	}
	if k := keysOn(d); len(k) != 1 {
		return fmt.Errorf("keys %v", k)
	}
	for name := range d.Files() {
		if strings.HasPrefix(path.Base(name), ".") {
			return fmt.Errorf("%s is left behind", name)
		}
	}
	c := &core{ordered: true}
	if err := drain(b, c); err != nil {
		return err
	}
	slices.Sort(c.got)
	if c.got = slices.Compact(c.got); len(c.got) != want {
		return fmt.Errorf("%d observations, want %d: %v", len(c.got), want, c.got)
	}
	return nil
}

// TestRekey: everything is under a new key, the old one is gone, no old
// segment opens, and the buffer goes on.
func TestRekey(t *testing.T) {
	d, clk := powerloss.New(), newClock()
	b, _ := openOwn(t, d, clk)
	if err := fourParts(b); err != nil {
		t.Fatal(err)
	}
	old, used := d.Files(), b.used
	if err := b.Rekey(); err != nil {
		t.Fatal(err)
	}
	if k := keysOn(d); !slices.Equal(k, []string{"key-2"}) || b.used != used {
		t.Fatalf("keys %v, %v bytes, were %v", k, b.used, used)
	}
	n, positions := 0, 0
	for name, content := range d.Files() {
		if strings.HasSuffix(name, segmentSuffix) {
			n++
			if _, err := openHeader(b.keys, segmentText, content); err != nil {
				t.Errorf("%s: %v", name, err)
			}
			if _, err := openHeader(b.keys, segmentText, old[name]); !errors.Is(err, errWrongKey) {
				t.Errorf("old %s: %v", name, err)
			}
		} else if path.Base(name) == positionName {
			positions++
			if _, err := openHeader(b.keys, positionText, content); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
	if n != 4 || positions != 4 {
		t.Fatalf("%d segments, %d positions", n, positions)
	}
	c := &core{} // without a restart
	if err := drain(b, c); err != nil || len(c.got) != inFourParts {
		t.Fatalf("%v, %d delivered", err, len(c.got))
	}
	if err := b.Enqueue(ctx, numbered(90, 1)); err != nil {
		t.Fatal(err)
	}
	if err := complete(d, clk, 1); err != nil {
		t.Fatal(err)
	}
}

// rekeyLoss cuts the power at the n-th operation of a key change, and again
// while the next start finishes it.
func rekeyLoss(n int, seed uint64, hook func(op, name string) error) (over bool, _ error) {
	r := rand.New(rand.NewPCG(uint64(n), seed)) //nolint:gosec // reproducible on purpose
	d, clk := powerloss.New(), newClock()
	b, err := Open(ownKeys(d, clk, &bytes.Buffer{}))
	if err != nil {
		return false, err
	}
	if err := fourParts(b); err != nil {
		return false, err
	}
	d.Hook = hook
	d.LoseAt(n)
	over = b.Rekey() == nil
	for range 2 {
		d = d.After(r)
		d.Hook = hook
		if err := eachSegmentOpens(d); err != nil {
			return over, err
		}
		d.LoseAt(1 + r.IntN(40))
		_, _ = Open(ownKeys(d, clk, &bytes.Buffer{}))
	}
	return over, complete(d.After(r), clk, inFourParts)
}

// eachSegmentOpens says whether each segment and position on d, old or new, has
// its key there.
func eachSegmentOpens(d *powerloss.Disk) error {
	b := &Buffer{opts: Options{Dir: dirOnDisk}, fs: d, keys: map[uint32]key{}}
	if damaged, _, err := b.readKeys(); err != nil || len(damaged) > 0 {
		return fmt.Errorf("keys %v damaged, %w", damaged, err)
	}
	for name, content := range d.Files() {
		if strings.HasSuffix(name, segmentSuffix) && !strings.Contains(name, unreadableDir) {
			if _, err := openHeader(b.keys, segmentText, content); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
		if path.Base(name) == positionName {
			if _, err := openHeader(b.keys, positionText, content); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	return nil
}

// idleLoss cuts the power at the n-th operation of a day's work: a buffer that
// was emptied renews its key and is used again.
func idleLoss(n int, seed uint64, hook func(op, name string) error) (over bool, _ error) {
	r := rand.New(rand.NewPCG(uint64(n), seed)) //nolint:gosec // reproducible on purpose
	d, clk := powerloss.New(), newClock()
	d.Hook = hook
	d.LoseAt(n)
	want := 0
	if b, err := Open(ownKeys(d, clk, &bytes.Buffer{})); err == nil {
		c := &core{}
		for i := range 3 {
			if b.Enqueue(ctx, numbered(i, 1)) == nil && i == 2 {
				want = 1
			}
			clk.Advance(25 * time.Hour)
			if i < 2 {
				_ = drain(b, c)
			}
		}
	}
	over = !d.Lost()
	d = d.After(r)
	var log bytes.Buffer
	b, err := Open(ownKeys(d, clk, &log))
	if err != nil {
		return over, err
	}
	if b.Corrupt() != 0 || log.Len() != 0 || b.Depth() < want {
		return over, fmt.Errorf("depth %d, want %d; %s", b.Depth(), want, log.String())
	}
	return over, nil
}

type loss func(n int, seed uint64, hook func(op, name string) error) (bool, error)

// TestPowerLossWithKeys: wherever the power goes while a key is made or
// changed, every segment is the old or the new one with its key beside it, the
// next start finishes, and nothing is taken for damage.
func TestPowerLossWithKeys(t *testing.T) {
	for name, at := range map[string]loss{"rekey": rekeyLoss, "idle": idleLoss, "switch": switchLoss} {
		t.Run(name, func(t *testing.T) {
			n := 1
			for over := false; !over; n++ {
				for seed := range uint64(12) {
					var err error
					if over, err = at(n, seed, nil); err != nil {
						t.Fatalf("operation %d, seed %d: %v", n, seed, err)
					}
				}
			}
			if n < 20 {
				t.Fatalf("only %d operations", n)
			}
		})
	}
}

// TestEverySyncWithKeysIsNeeded: see TestEverySyncIsNeeded.
func TestEverySyncWithKeysIsNeeded(t *testing.T) {
	for what, c := range map[string]struct {
		op, pattern string
		at          loss
	}{
		"key":                {"sync", "/.key-*", rekeyLoss},
		"name of the key":    {"syncdir", "", rekeyLoss},
		"rewritten segment":  {"sync", "/*/.*.seg-*", rekeyLoss},
		"its name":           {"syncdir", "/*", rekeyLoss},
		"deletions of a day": {"syncdir", "/*", idleLoss},
		"new key, switch":    {"sync", "/.key-*", switchLoss},
		"segment, switch":    {"sync", "/*/.*.seg-*", switchLoss},
		"its name, switch":   {"syncdir", "/*", switchLoss},
		"unreadable, switch": {"syncdir", "/" + unreadableDir, switchLoss},
	} {
		t.Run(what, func(t *testing.T) {
			lie := func(op, name string) error {
				if ok, _ := path.Match(dirOnDisk+c.pattern, filepath.ToSlash(name)); ok && op == c.op {
					return powerloss.ErrLie
				}
				return nil
			}
			for n := 1; n < 60; n++ {
				for seed := range uint64(12) {
					if _, err := c.at(n, seed, lie); err != nil {
						return
					}
				}
			}
			t.Fatal("nothing was lost without this sync")
		})
	}
}

// TestRekeyFails: each operation in turn fails. Either the buffer works on with
// the old keys, or it is closed until Open finishes the change. Then nothing is
// sent in between. Nothing is lost. A full disk closes it only when a file is
// already replaced or deleted.
// openWatch is a disk that remembers the names it was asked to open.
type openWatch struct {
	*powerloss.Disk
	opened []string
}

func (w *openWatch) OpenFile(name string, flag int, perm fs.FileMode) (fsutil.File, error) {
	w.opened = append(w.opened, path.Base(filepath.ToSlash(name)))
	return w.Disk.OpenFile(name, flag, perm)
}

// TestRekeyDoesNotOpenATakenName: a name of the next key that appears after
// the start is refused from the listing, without opening it: something that
// is not a file there could make the call wait for ever with the lock held.
func TestRekeyDoesNotOpenATakenName(t *testing.T) {
	for _, taken := range []bool{false, true} {
		d := &openWatch{Disk: powerloss.New()}
		o := ownKeys(d.Disk, newClock(), &bytes.Buffer{})
		o.fs = d
		b, err := Open(o)
		if err != nil {
			t.Fatal(err)
		}
		if taken {
			d.Put(path.Join(dirOnDisk, keyName(2)), []byte("x"))
		}
		d.opened = nil
		err = b.Rekey()
		if taken && (err == nil || !strings.Contains(err.Error(), "was not there at the start")) || !taken && err != nil {
			t.Fatalf("taken %t: %v", taken, err)
		}
		if taken && slices.Contains(d.opened, keyName(2)) {
			t.Fatalf("opened %v", d.opened)
		}
	}
}

func TestRekeyFails(t *testing.T) {
	for _, why := range []syscall.Errno{syscall.EIO, errFull} {
		t.Run(why.Error(), func(t *testing.T) { rekeyFails(t, why) })
	}
}

func rekeyFails(t *testing.T, why syscall.Errno) {
	closed, waits := 0, 0
	for fail := 1; ; fail++ {
		d, clk, n := powerloss.New(), newClock(), 0
		b, _ := openOwn(t, d, clk)
		if err := fourParts(b); err != nil {
			t.Fatal(err)
		}
		failed := ""
		d.Hook = func(op, _ string) error {
			if op == "read" || op == "open" || op == "readdir" {
				return nil
			}
			if n++; n == fail {
				failed = op
				return why
			}
			return nil
		}
		err := b.Rekey()
		d.Hook = nil
		writes := failed == "create" || failed == "write" || failed == "sync"
		switch c := (&core{calls: 1 << 30}); {
		case err == nil && failed == "": // every operation was tried
			if why == syscall.EIO && (closed < 20 || waits > 0) || why == errFull && waits != 15 {
				t.Fatalf("closed %d times, waited %d times", closed, waits)
			}
			return
		case err == nil: // a position was written with the reserve
			if why != errFull {
				t.Fatalf("operation %d, %s: no error", fail, failed)
			}
		case !errors.Is(err, why):
			t.Fatalf("operation %d: %v", fail, err)
		case b.closed:
			closed++
			if _, err := b.Flush(ctx, c, 0); !errors.Is(err, errClosed) || len(c.got) > 0 {
				t.Fatalf("operation %d: %v, sent %v", fail, err, c.got)
			}
			if why == errFull && writes || errors.Is(err, ErrNoRoom) {
				t.Fatalf("operation %d, %s: closed by a full disk: %v", fail, failed, err)
			}
		default:
			if why == errFull && writes {
				if waits++; !errors.Is(err, ErrNoRoom) {
					t.Fatalf("operation %d, %s: %v", fail, failed, err)
				}
			}
			if err := b.Enqueue(ctx, nil); err != nil {
				t.Fatalf("operation %d: %v", fail, err)
			}
			if b.KeyChangePending() {
				if err := b.FinishRekey(); err != nil || b.KeyChangePending() || !slices.Equal(keysOn(d), []string{"key-2"}) {
					t.Fatalf("operation %d: %v, keys %v", fail, err, keysOn(d))
				}
			}
		}
		if err := complete(d, clk, inFourParts); err != nil {
			t.Fatalf("operation %d: %v", fail, err)
		}
	}
}

// TestRekeyAgainAfterAFailedSync: a new key that is perhaps not durable is not
// used, and does not stop the next change.
func TestRekeyAgainAfterAFailedSync(t *testing.T) {
	d := powerloss.New()
	b, _ := openOwn(t, d, newClock())
	if err := b.Enqueue(ctx, numbered(0, 3)); err != nil {
		t.Fatal(err)
	}
	d.Hook = func(op, _ string) error {
		if op == "syncdir" {
			return syscall.EIO
		}
		return nil
	}
	if err := b.Rekey(); !errors.Is(err, syscall.EIO) || b.closed || b.KeyChangePending() {
		t.Fatalf("%v, closed %t", err, b.closed)
	}
	d.Hook = nil
	if err := b.Rekey(); err != nil || len(keysOn(d)) != 1 {
		t.Fatalf("%v, keys %v", err, keysOn(d))
	}
	c := &core{}
	if err := drain(b, c); err != nil || len(c.got) != 3 {
		t.Fatalf("%v, delivered %v", err, c.got)
	}
}

// TestRekeyAfterAFailedCall: the file that a failed call left behind goes
// before its key, and is not taken for a loss.
func TestRekeyAfterAFailedCall(t *testing.T) {
	d, clk := powerloss.New(), newClock()
	b, _ := openOwn(t, d, clk)
	d.Hook = func(op, name string) error {
		if op == "remove" || op == "syncdir" && strings.HasSuffix(filepath.ToSlash(name), "/main") {
			return syscall.EIO
		}
		return nil
	}
	if err := b.Enqueue(ctx, numbered(0, 2)); !errors.Is(err, syscall.EIO) {
		t.Fatal(err)
	}
	d.Hook = nil
	if n := len(d.Files()); n != 3 {
		t.Fatalf("%d files, want the key, the reserve and the leftover", n)
	}
	if err := b.Rekey(); err != nil {
		t.Fatal(err)
	}
	// Its deletion is on disk before the key goes: no power loss brings it
	// back without its key.
	for seed := range uint64(12) {
		after := d.After(rand.New(rand.NewPCG(1, seed))) //nolint:gosec // reproducible on purpose
		if b, log := openOwn(t, after, clk); b.Corrupt() != 0 || log.Len() != 0 {
			t.Fatalf("seed %d: corrupt %d; %s", seed, b.Corrupt(), log.String())
		}
	}
	if err := complete(d, clk, 0); err != nil {
		t.Fatal(err)
	}
}

// TestRewriteKeepsDamageInItsPlace: a damaged record stays one lost
// observation, and the ones around it stay readable, also without a restart.
func TestRewriteKeepsDamageInItsPlace(t *testing.T) {
	d, clk := powerloss.New(), newClock()
	b, _ := openOwn(t, d, clk)
	if err := b.Enqueue(ctx, numbered(0, 45)); err != nil {
		t.Fatal(err)
	}
	for name, content := range d.Files() {
		if strings.HasSuffix(name, segmentName(1)) {
			content[len(content)-1] ^= 1       // its last record
			content[headerSize+frameSize] ^= 1 // and its first one
			d.Put(name, content)
		}
	}
	b, _ = openOwn(t, d, clk)
	if err := b.Rekey(); err != nil {
		t.Fatal(err)
	}
	c := &core{calls: 1}
	if _, err := b.Flush(ctx, c, 5); err == nil || !slices.Equal(c.got, []int{1, 2, 3, 4, 5}) {
		t.Fatalf("%v, delivered %v", err, c.got)
	}
	b, _ = openOwn(t, d, clk)
	if b.Corrupt() != 1 || b.Depth() != 38 {
		t.Fatalf("corrupt %d, depth %d", b.Corrupt(), b.Depth())
	}
}

// TestLostKey: a key that is missing, damaged or replaced costs what it
// encrypted, in every stream and exactly once. The files are set aside, a new
// key is made, and the buffer goes on.
func TestLostKey(t *testing.T) {
	const file = dirOnDisk + "/key-1"
	for what, spoil := range map[string]func(*powerloss.Disk){
		"missing":  func(d *powerloss.Disk) { _ = d.Remove(file) },
		"short":    func(d *powerloss.Disk) { d.Put(file, make([]byte, KeySize-1)) },
		"long":     func(d *powerloss.Disk) { d.Put(file, append(d.Files()[file], 1)) },
		"empty":    func(d *powerloss.Disk) { d.Put(file, nil) },
		"zeros":    func(d *powerloss.Disk) { d.Put(file, make([]byte, KeySize)) },
		"replaced": func(d *powerloss.Disk) { d.Put(file, bytes.Repeat([]byte{1}, KeySize)) },
	} {
		t.Run(what, func(t *testing.T) {
			d, clk := powerloss.New(), newClock()
			b, _ := openOwn(t, d, clk)
			if err := fourParts(b); err != nil {
				t.Fatal(err)
			}
			segments := 0
			for name := range d.Files() {
				if strings.HasSuffix(name, segmentSuffix) {
					segments++
				}
			}
			spoil(d)
			spoiled, kept := d.Files()[file]
			b, log := openOwn(t, d, clk)
			ct, _ := b.Named("ct")
			if n := b.Corrupt() + ct.Corrupt(); n != inFourParts || log.Len() == 0 {
				t.Fatalf("%d lost, want %d; %s", n, inFourParts, log.String())
			}
			// The positions went with the key, so what was delivered of the
			// first segments is counted too: the log must not call it exact.
			if n := strings.Count(log.String(), "at most this many"); n != 4 {
				t.Fatalf("%d of 4 counts are called an upper bound: %s", n, log.String())
			}
			aside, keyKept := 0, false
			for name, content := range d.Files() {
				if strings.Contains(name, unreadableDir) {
					if strings.HasSuffix(name, segmentSuffix) {
						aside++
					} else {
						keyKept = bytes.Equal(content, spoiled)
					}
				}
			}
			if aside != segments || keyKept != kept {
				t.Fatalf("%d of %d segments set aside, key %t", aside, segments, keyKept)
			}
			if k := keysOn(d); !slices.Equal(k, []string{"key-2"}) {
				t.Fatalf("keys %v", k)
			}
			if err := errors.Join(b.Enqueue(ctx, numbered(100, 2)), ct.Enqueue(ctx, numbered(102, 2))); err != nil {
				t.Fatal(err)
			}
			if err := complete(d, clk, 4); err != nil { // and nothing is counted again
				t.Fatal(err)
			}
		})
	}
}

// TestDamagedKeyOfAnEmptyBuffer: it is not used only because no segment shows
// that it is wrong.
func TestDamagedKeyOfAnEmptyBuffer(t *testing.T) {
	for _, raw := range [][]byte{nil, make([]byte, KeySize-1), make([]byte, KeySize), bytes.Repeat([]byte{1}, KeySize+1)} {
		d, clk := powerloss.New(), newClock()
		openOwn(t, d, clk)
		d.Put(dirOnDisk+"/key-1", raw)
		b, log := openOwn(t, d, clk)
		if !slices.Equal(keysOn(d), []string{"key-2"}) || b.Corrupt() != 0 || log.Len() == 0 {
			t.Fatalf("%d bytes: keys %v, corrupt %d, %s", len(raw), keysOn(d), b.Corrupt(), log.String())
		}
	}
}

// TestPositionProvesTheKey: the key that opens a position is not set aside for
// a segment it does not open.
func TestPositionProvesTheKey(t *testing.T) {
	d, other, clk := powerloss.New(), powerloss.New(), newClock()
	b, _ := openOwn(t, d, clk)
	if err := errors.Join(b.Enqueue(ctx, numbered(0, 1)), drain(b, &core{})); err != nil {
		t.Fatal(err)
	}
	o, _ := openOwn(t, other, clk)
	if err := o.Enqueue(ctx, numbered(0, 1)); err != nil {
		t.Fatal(err)
	}
	for name, content := range other.Files() {
		if strings.HasSuffix(name, segmentSuffix) {
			d.Put(path.Join(path.Dir(filepath.ToSlash(name)), segmentName(2)), content)
		}
	}
	if b, _ = openOwn(t, d, clk); !slices.Equal(keysOn(d), []string{"key-1"}) || b.Corrupt() != 1 {
		t.Fatalf("keys %v, corrupt %d", keysOn(d), b.Corrupt())
	}
}

// TestForeignSegmentDoesNotCostTheKey: a segment that names the key but was
// encrypted with another one is damaged; the key opens the others.
func TestForeignSegmentDoesNotCostTheKey(t *testing.T) {
	d, other, clk := powerloss.New(), powerloss.New(), newClock()
	for _, disk := range []*powerloss.Disk{d, other} {
		b, _ := openOwn(t, disk, clk)
		if err := fourParts(b); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range other.Files() {
		if strings.Contains(filepath.ToSlash(name), "/main/") {
			d.Put(name, content)
		}
	}
	b, _ := openOwn(t, d, clk)
	ct, _ := b.Named("ct")
	if b.Corrupt() != 10 || b.Depth() != 0 || b.Held() != 10 || ct.Depth()+ct.Held() != 20 || !slices.Equal(keysOn(d), []string{"key-1"}) {
		t.Fatalf("corrupt %d, main %d and %d, ct %d and %d, keys %v", b.Corrupt(), b.Depth(), b.Held(), ct.Depth(), ct.Held(), keysOn(d))
	}
}

// TestLostOldKey: when a key change was interrupted and the old key is lost
// then, only what was still under it is lost.
func TestLostOldKey(t *testing.T) {
	d, clk, renames := powerloss.New(), newClock(), 0
	b, _ := openOwn(t, d, clk)
	if err := fourParts(b); err != nil {
		t.Fatal(err)
	}
	d.Hook = func(op, _ string) error {
		if op == "rename" {
			if renames++; renames > 3 { // the key and two segments
				return syscall.EIO
			}
		}
		return nil
	}
	if err := b.Rekey(); err == nil {
		t.Fatal("no error")
	}
	d.Hook = nil
	if err := d.Remove(dirOnDisk + "/key-1"); err != nil {
		t.Fatal(err)
	}
	b, _ = openOwn(t, d, clk)
	ct, _ := b.Named("ct")
	c := &core{}
	if err := drain(b, c); err != nil {
		t.Fatal(err)
	}
	if lost := b.Corrupt() + ct.Corrupt(); len(c.got) == 0 || lost == 0 || len(c.got)+lost != inFourParts || !slices.Equal(keysOn(d), []string{"key-2"}) {
		t.Fatalf("%d delivered, %d lost, keys %v", len(c.got), lost, keysOn(d))
	}
}

// TestUnreadableKeyIsNotLost: an error while a key is read changes nothing, and
// the next start has everything.
func TestUnreadableKeyIsNotLost(t *testing.T) {
	d, clk := powerloss.New(), newClock()
	b, _ := openOwn(t, d, clk)
	if err := fourParts(b); err != nil {
		t.Fatal(err)
	}
	before := d.Files()
	for _, op := range []string{"open", "read"} {
		d.Hook = func(o, name string) error {
			if o == op && path.Base(name) == "key-1" {
				return syscall.EACCES
			}
			return nil
		}
		if _, err := Open(ownKeys(d, clk, &bytes.Buffer{})); !errors.Is(err, syscall.EACCES) {
			t.Fatalf("%s: %v", op, err)
		}
		if !maps.EqualFunc(before, d.Files(), bytes.Equal) {
			t.Fatalf("%s: the disk changed", op)
		}
	}
	d.Hook = nil
	if err := complete(d, clk, inFourParts); err != nil {
		t.Fatal(err)
	}
}

// TestKeyIsRenewedWhenNothingWaits: only after a day, and only when no stream
// has a segment, also while a start has not looked at all of them yet.
func TestKeyIsRenewedWhenNothingWaits(t *testing.T) {
	d, clk := powerloss.New(), newClock()
	b, _ := openOwn(t, d, clk)
	want := func(when, key string) {
		t.Helper()
		if k := keysOn(d); !slices.Equal(k, []string{key}) {
			t.Fatalf("%s: keys %v, want %s", when, k, key)
		}
	}
	put := func(s *Stream, n int) {
		t.Helper()
		if err := s.Enqueue(ctx, numbered(n, 1)); err != nil {
			t.Fatal(err)
		}
	}
	flush := func(s *Stream) {
		t.Helper()
		if _, err := s.Flush(ctx, &core{calls: 9}, 0); err != nil {
			t.Fatal(err)
		}
	}
	put(b.Stream, 0)
	flush(b.Stream)
	want("on the first day", "key-1")
	other, _ := b.Named("zz")
	put(b.Stream, 1)
	put(other, 2)
	clk.Advance(25 * time.Hour)
	flush(b.Stream)
	want("while another stream waits", "key-1")

	// A start that passes a loss in main before it has loaded zz.
	put(b.Stream, 3)
	for name := range d.Files() {
		if strings.Contains(filepath.ToSlash(name), "/main/") && strings.HasSuffix(name, segmentSuffix) {
			raw := d.Files()[name]
			raw[headerSize+frameSize] ^= 1
			d.Put(name, raw)
		}
	}
	b, _ = openOwn(t, d, clk)
	other, _ = b.Named("zz")
	if other.Depth() != 1 || b.Corrupt() != 1 {
		t.Fatalf("zz %d, corrupt %d", other.Depth(), b.Corrupt())
	}
	want("after a start", "key-1")
	flush(other)
	want("when the last one is delivered", "key-2")
	put(b.Stream, 4)
	flush(b.Stream)
	want("the same day", "key-2")
	clk.Advance(25 * time.Hour)
	openOwn(t, d, clk)
	want("at a start", "key-3")
}

// TestKindsOfKeyDoNotMix: a directory is used with a key from the credentials
// or with the buffer's own; the other way it is refused and not changed.
func TestKindsOfKeyDoNotMix(t *testing.T) {
	for _, own := range []bool{false, true} {
		d, clk := powerloss.New(), newClock()
		a, z := options(d, &bytes.Buffer{}), ownKeys(d, clk, &bytes.Buffer{})
		if own {
			a, z = z, a
		}
		b, err := Open(a)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Enqueue(ctx, numbered(0, 1)); err != nil {
			t.Fatal(err)
		}
		before := d.Files()
		if _, err := Open(z); err == nil || !strings.Contains(err.Error(), "other kind of key") {
			t.Errorf("own first %t: %v", own, err)
		}
		if !maps.EqualFunc(before, d.Files(), bytes.Equal) {
			t.Errorf("own first %t: the disk changed", own)
		}
	}
	o := options(powerloss.New(), &bytes.Buffer{})
	if b, err := Open(o); err != nil || b.Rekey() == nil {
		t.Errorf("rekey with a key from the credentials: %v", err)
	}
	o.OwnKeys = true
	if _, err := Open(o); err == nil {
		t.Error("both kinds accepted")
	}
}

// TestKeyFile runs on the real file system: a private file is made, and one
// that is not private any more is refused and not touched. For rights on
// Windows see windows_test.go.
func TestKeyFile(t *testing.T) {
	posix := runtime.GOOS != "windows"
	dir := t.TempDir()
	o := Options{Dir: dir, Policy: privacy.Full(), OwnKeys: true}
	b, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(b.Enqueue(ctx, numbered(0, 1)), b.Rekey(), b.Close()); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "key-2")
	if fi, err := os.Lstat(p); err != nil || posix && fi.Mode() != 0o600 || fi.Size() != KeySize {
		t.Fatalf("%v, %v", fi, err)
	}
	if b, err = Open(o); err != nil || b.Depth() != 1 {
		t.Fatalf("reopen: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "other")
	cases := map[string]struct{ do, undo func() error }{
		"second name": {func() error { return os.Link(p, other) }, func() error { return os.Remove(other) }},
		"link": {
			func() error { return errors.Join(os.Rename(p, other), os.Symlink(other, p)) },
			func() error { return os.Rename(other, p) },
		},
		"directory": {
			func() error { return errors.Join(os.Rename(p, other), os.Mkdir(p, 0o700)) },
			func() error { return errors.Join(os.Remove(p), os.Rename(other, p)) },
		},
	}
	if posix {
		cases["mode"] = struct{ do, undo func() error }{func() error { return os.Chmod(p, 0o640) }, func() error { return os.Chmod(p, 0o600) }} //nolint:gosec // the point of the test
	}
	for what, c := range cases {
		if err := c.do(); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(o); err == nil || !strings.Contains(err.Error(), p) {
			t.Errorf("%s: %v", what, err)
		}
		if err := c.undo(); err != nil {
			t.Fatal(err)
		}
		b, err := Open(o)
		if err != nil || b.Depth() != 1 {
			t.Fatalf("after %s: %v", what, err)
		}
		if err := b.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
