package buffer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/fsutil/powerloss"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// The tests in this file run the buffer on a disk in memory that loses what
// was not synced, fails when told to, and can be read and changed quickly.

// dirOnDisk is the directory of the buffer on the simulated disk. Its Files have
// slashes on every system, so tests join these names with package path.
const dirOnDisk = "/state/buffer"

func options(d *powerloss.Disk, log *bytes.Buffer) Options {
	return Options{
		Dir: dirOnDisk, Policy: privacy.Full(), Key: credential.NewSecret(strings.Repeat("\x07", KeySize)), MaxBytes: 12_000, fs: d,
		Clock: clock.NewFake(time.Date(2026, 10, 24, 0, 0, 0, 0, time.UTC)),
		Log:   slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelError})),
	}
}

func mustOpen(t *testing.T, d *powerloss.Disk) (*Buffer, *bytes.Buffer) {
	t.Helper()
	var log bytes.Buffer
	b, err := Open(options(d, &log))
	if err != nil {
		t.Fatal(err)
	}
	return b, &log
}

func numbered(from, n int) []submit.Observation {
	var out []submit.Observation
	for i := from; i < from+n; i++ {
		out = append(out, submit.Observation{
			Target: submit.Target{Kind: submit.KindFile, Host: "h.example.test", Path: "/" + strconv.Itoa(i)},
			Method: submit.MethodAdapter, ObservedAt: time.Unix(0, 0),
		})
	}
	return out
}

// core remembers what it took. With ordered set, drain fails when a stream
// delivers out of order. It has observations switched off while off is
// set, and is unreachable after calls more requests.
type core struct {
	got     []int
	ordered bool
	off     bool
	calls   int
	// number, when set, is asked for the number of an observation.
	number func(submit.Observation) int
}

func (c *core) Submit(_ context.Context, obs []submit.Observation) (submit.Result, error) {
	var r submit.Result
	if c.calls == 0 {
		return r, errors.New("unreachable")
	}
	c.calls--
	for i, o := range obs {
		n, _ := strconv.Atoi(o.Target.Path[1:])
		if c.number != nil {
			n = c.number(o)
		}
		if c.off {
			r.Rejected = append(r.Rejected, submit.Rejection{Index: i, Code: "invalid_target", Message: submit.LocalStoreDisabled + ": off"})
			continue
		}
		c.got = append(c.got, n)
	}
	return r, nil
}

func (c *core) has(n int) bool { return slices.Contains(c.got, n) }

var ctx = context.Background()

// drain delivers everything in b, held ones first.
func drain(b *Buffer, c *core) error {
	c.off, c.calls = false, 1<<30
	for _, name := range slices.Sorted(maps.Keys(b.streams)) {
		s := b.streams[name]
		for _, deliver := range []func(context.Context, Submitter, int) (FlushResult, error){s.Release, s.Flush} {
			from := len(c.got)
			if _, err := deliver(ctx, c, 3); err != nil {
				return err
			}
			if c.ordered && !slices.IsSorted(c.got[from:]) {
				return fmt.Errorf("%s out of order: %v", name, c.got[from:])
			}
		}
	}
	return nil
}

// work uses the buffer for a while, in two streams and with restarts, and
// returns the observations whose Enqueue succeeded. It ends early when an
// operation fails.
func work(d *powerloss.Disk, c *core) (safe []int) {
	n := 0
	for round := range 3 {
		b, err := Open(options(d, &bytes.Buffer{}))
		if err != nil {
			return safe
		}
		ct, err := b.Named("ct")
		if err != nil {
			return safe
		}
		put := func(s *Stream, k int) bool {
			err := s.Enqueue(ctx, numbered(n, k))
			for i := n; i < n+k && err == nil; i++ {
				safe = append(safe, i)
			}
			n += k
			return err == nil
		}
		flush := func(s *Stream, calls int, off bool) bool {
			c.calls, c.off = calls, off
			_, err := s.Flush(ctx, c, 4)
			c.calls, c.off = 0, false
			return !d.Lost() && (err == nil || err.Error() == "buffer flush: unreachable")
		}
		if !put(b.Stream, 1) || !put(b.Stream, 14) || !put(ct, 3) ||
			!flush(b.Stream, 2, false) || !put(b.Stream, 5) || !flush(ct, 1, true) ||
			!flush(b.Stream, 100*round, false) || !put(b.Stream, 2) {
			return safe
		}
		c.calls = 100
		if _, err := ct.Release(ctx, c, 2); err != nil {
			return safe
		}
		c.calls = 0
		_ = b.Close()
	}
	return safe
}

// lossAt runs work with a power loss at its n-th operation, once more during
// the next start, and says what is wrong afterwards.
func lossAt(n int, seed uint64, hook func(op, name string) error) error {
	r := rand.New(rand.NewPCG(uint64(n), seed)) //nolint:gosec // reproducible on purpose
	d, c := powerloss.New(), &core{}
	d.Hook = hook
	d.LoseAt(n)
	safe := work(d, c)
	d = d.After(r)
	d.Hook = hook
	d.LoseAt(1 + r.IntN(8))
	if b, err := Open(options(d, &bytes.Buffer{})); err == nil {
		_ = drain(b, c)
	}
	d = d.After(r)
	var log bytes.Buffer
	b, err := Open(options(d, &log))
	if err != nil {
		return err
	}
	if b.Corrupt() != 0 || log.Len() != 0 {
		return fmt.Errorf("a power loss was taken for damage: %d, %s", b.Corrupt(), log.String())
	}
	c.ordered = true
	if err := drain(b, c); err != nil {
		return err
	}
	for _, i := range safe {
		if !c.has(i) {
			return fmt.Errorf("observation %d is lost", i)
		}
	}
	for name := range filesWithoutReserve(d) {
		if path.Base(name) != positionName {
			return fmt.Errorf("%s is left behind", name)
		}
	}
	return nil
}

// operations counts what work does without a loss.
func operations() int {
	d, n := powerloss.New(), 0
	d.Hook = func(op, _ string) error {
		if op != "open" && op != "read" && op != "readdir" {
			n++
		}
		return nil
	}
	work(d, &core{})
	return n
}

// TestPowerLoss: whenever the power goes, everything Enqueue confirmed reaches
// the core, and nothing is reported as damaged.
func TestPowerLoss(t *testing.T) {
	total := operations()
	if total < 100 {
		t.Fatalf("only %d operations", total)
	}
	for n := 1; n <= total+1; n++ {
		for seed := range uint64(5) {
			if err := lossAt(n, seed, nil); err != nil {
				t.Fatalf("loss at operation %d of %d, seed %d: %v", n, total, seed, err)
			}
		}
	}
}

// TestEverySyncIsNeeded: a disk that only claims to sync one kind of file or
// directory loses something in the same runs, so TestPowerLoss would notice a
// missing sync.
func TestEverySyncIsNeeded(t *testing.T) {
	is := func(op, pattern string) func(string, string) bool {
		return func(o, name string) bool { ok, _ := path.Match(pattern, filepath.ToSlash(name)); return o == op && ok }
	}
	for what, match := range map[string]func(op, name string) bool{
		"new segment":           is("sync", dirOnDisk+"/*/.*.seg-*"),
		"more records":          is("sync", dirOnDisk+"/*/*.seg"),
		"position":              is("sync", dirOnDisk+"/*/.position-*"),
		"names in a stream":     is("syncdir", dirOnDisk+"/*"),
		"names of streams":      is("syncdir", dirOnDisk),
		"name of the directory": is("syncdir", "/state"),
	} {
		t.Run(what, func(t *testing.T) {
			lie := func(op, name string) error {
				if match(op, name) {
					return powerloss.ErrLie
				}
				return nil
			}
			for n := 1; n <= operations()+1; n++ {
				for seed := range uint64(5) {
					if lossAt(n, seed, lie) != nil {
						return
					}
				}
			}
			t.Fatal("nothing was lost without this sync")
		})
	}
}

// TestEveryFailureIsSurvived: each operation in turn fails once, as on a full
// disk. The buffer goes on without a restart, a call that failed leaves nothing
// behind, and nothing is lost or taken for damage.
func TestEveryFailureIsSurvived(t *testing.T) {
	script := func(fail int, persist bool) (failed bool) {
		d, c, n := powerloss.New(), &core{}, 0
		b, _ := mustOpen(t, d)
		d.Hook = func(op, _ string) error {
			if op == "open" || op == "read" || op == "readdir" {
				return nil
			}
			n++
			// persist: nothing can be removed or cut off after it either.
			if n == fail || persist && failed && (op == "remove" || op == "truncate") {
				failed = true
				return syscall.ENOSPC
			}
			return nil
		}
		next, want := 0, []int{}
		put := func(k int) {
			batch := numbered(next, k)
			for i := range batch {
				want = append(want, next+i)
			}
			next += k
			for b.Enqueue(ctx, batch) != nil { // the caller keeps it and comes back
				persist = false
			}
		}
		put(2)
		put(16)
		c.calls = 2
		_, _ = b.Flush(ctx, c, 4)
		put(3)
		c.off, c.calls = true, 1
		_, _ = b.Flush(ctx, c, 2)
		_ = b.Close()
		d.Hook = nil
		b, log := mustOpen(t, d)
		if err := drain(b, c); err != nil {
			t.Fatal(err)
		}
		if b.Corrupt() != 0 || log.Len() != 0 {
			t.Fatalf("operation %d: corrupt %d, %s", fail, b.Corrupt(), log.String())
		}
		for _, i := range want {
			if !c.has(i) {
				t.Fatalf("operation %d: observation %d is lost (%v)", fail, i, c.got)
			}
		}
		if b.used != [2]int64{} {
			t.Fatalf("operation %d: %v bytes counted in an empty buffer", fail, b.used)
		}
		return failed
	}
	for _, persist := range []bool{false, true} {
		fail := 1
		for script(fail, persist) {
			fail++
		}
		if fail < 30 {
			t.Fatalf("only %d operations", fail)
		}
	}
}

// TestFailedCallLeavesNothing: a call over several segments that fails in the
// last one takes the others back.
func TestFailedCallLeavesNothing(t *testing.T) {
	d := powerloss.New()
	b, _ := mustOpen(t, d)
	if err := b.Enqueue(ctx, numbered(0, 1)); err != nil {
		t.Fatal(err)
	}
	before, used, renames := d.Files(), b.used, 0
	d.Hook = func(op, _ string) error {
		if op == "rename" {
			if renames++; renames == 2 {
				return syscall.ENOSPC
			}
		}
		return nil
	}
	if err := b.Enqueue(ctx, numbered(1, 40)); !errors.Is(err, syscall.ENOSPC) {
		t.Fatal(err)
	}
	if b.Depth() != 1 || b.used != used || !maps.EqualFunc(before, d.Files(), bytes.Equal) {
		t.Fatalf("depth %d, used %v, was %v, files %d", b.Depth(), b.used, used, len(d.Files()))
	}
}

// filled is a disk with waiting and held observations and a position.
func filled(t *testing.T) *powerloss.Disk {
	t.Helper()
	d := powerloss.New()
	b, _ := mustOpen(t, d)
	c := &core{off: true, calls: 1}
	if err := b.Enqueue(ctx, numbered(0, 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Flush(ctx, c, 0); err != nil {
		t.Fatal(err)
	}
	others := numbered(1, 3)
	for i := range others { // not local-store ones
		others[i].Target.Kind, others[i].Method = submit.KindHostPortSNI, submit.MethodProbe
	}
	if err := b.Enqueue(ctx, others); err != nil {
		t.Fatal(err)
	}
	return d
}

// TestAnyDamagedByte: whichever byte of whichever file changes, the buffer
// opens, only that file's part is lost, and it is never taken for a file of
// another version.
func TestAnyDamagedByte(t *testing.T) {
	files := filesWithoutReserve(filled(t))
	if len(files) != 4 { // a segment and a position, twice
		t.Fatalf("%d files", len(files))
	}
	for name, content := range files {
		for i := range content {
			for _, bit := range []byte{0x01, 0x80} {
				d := filled(t)
				bad := slices.Clone(d.Files()[name])
				bad[i] ^= bit
				d.Put(name, bad)
				b, log := mustOpen(t, d)
				if log.Len() == 0 {
					t.Fatalf("%s byte %d: not logged", name, i)
				}
				c := &core{}
				if err := drain(b, c); err != nil {
					t.Fatalf("%s byte %d: %v", name, i, err)
				}
				isPosition := path.Base(name) == positionName
				if isPosition != (b.Corrupt() == 0) || isPosition && len(c.got) != 4 || !isPosition && strings.Contains(name, heldSuffix) && len(c.got) != 3 {
					t.Fatalf("%s byte %d: corrupt %d, delivered %v", name, i, b.Corrupt(), c.got)
				}
				if err := b.Enqueue(ctx, numbered(9, 1)); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}

// TestNewerFormatIsRefused: an intact file with another format number is
// neither read nor changed, whatever follows its stamp, and nothing else is.
func TestNewerFormatIsRefused(t *testing.T) {
	for name := range filesWithoutReserve(filled(t)) {
		text := segmentText
		if path.Base(name) == positionName {
			text = positionText
		}
		for _, rest := range []string{"", "something new"} {
			d := filled(t)
			d.Put(name, append(fsutil.Stamp(text, formatNumber+1), rest...))
			d.Put(filepath.Join(filepath.Dir(name), ".position-1"), nil) // would be removed by a start
			before := d.Files()
			_, err := Open(options(d, &bytes.Buffer{}))
			if !errors.Is(err, fsutil.ErrUnsupported) || !strings.Contains(filepath.ToSlash(err.Error()), name) {
				t.Errorf("%s: %v", name, err)
			}
			if !maps.EqualFunc(before, d.Files(), bytes.Equal) {
				t.Errorf("%s: the disk changed", name)
			}
		}
	}
}

// TestAnotherOwnerOrKeyIsRefused: nothing is sent and nothing changes.
func TestAnotherOwnerOrKeyIsRefused(t *testing.T) {
	d := filled(t)
	before := d.Files()
	o := options(d, &bytes.Buffer{})
	o.Owner = "someone else"
	if _, err := Open(o); !errors.Is(err, ErrOtherOwner) {
		t.Errorf("owner: %v", err)
	}
	o = options(d, &bytes.Buffer{})
	o.Key = credential.NewSecret(strings.Repeat("\x08", KeySize))
	if _, err := Open(o); !errors.Is(err, errWrongKey) {
		t.Errorf("key: %v", err)
	}
	if !maps.EqualFunc(before, d.Files(), bytes.Equal) {
		t.Error("the disk changed")
	}
}

// TestReadErrorIsNotDamage: a file that cannot be read now may be readable
// later, so the buffer does not open and changes nothing. The reserve holds no
// data: TestReserveNeverStopsTheBuffer.
func TestReadErrorIsNotDamage(t *testing.T) {
	for _, op := range []string{"readdir", "open", "read"} {
		for fail := 1; ; fail++ {
			d, n := filled(t), 0
			before := d.Files()
			d.Hook = func(o, name string) error {
				if o == op && path.Base(name) != reserveName {
					if n++; n == fail {
						return syscall.EIO
					}
				}
				return nil
			}
			_, err := Open(options(d, &bytes.Buffer{}))
			if n < fail {
				if fail == 1 {
					t.Fatalf("no %s", op)
				}
				break
			}
			if !errors.Is(err, syscall.EIO) {
				t.Fatalf("%s %d: %v", op, fail, err)
			}
			if !maps.EqualFunc(before, d.Files(), bytes.Equal) {
				t.Fatalf("%s %d: the disk changed", op, fail)
			}
		}
	}
}

// filesWithoutReserve returns d.Files without the buffer's reserve file.
func filesWithoutReserve(d *powerloss.Disk) map[string][]byte {
	m := d.Files()
	delete(m, path.Join(dirOnDisk, reserveName))
	return m
}

// segmentFiles returns the segments in d.Files.
func segmentFiles(d *powerloss.Disk) map[string][]byte {
	m := d.Files()
	maps.DeleteFunc(m, func(name string, _ []byte) bool { return !strings.HasSuffix(name, segmentSuffix) })
	return m
}

// segments fills main with observations 0 to 44 and returns the paths of its
// segments in order.
func segments(t *testing.T) (*powerloss.Disk, []string) {
	t.Helper()
	d := powerloss.New()
	b, _ := mustOpen(t, d)
	if err := b.Enqueue(ctx, numbered(0, 45)); err != nil {
		t.Fatal(err)
	}
	names := slices.Sorted(maps.Keys(segmentFiles(d)))
	if len(names) < 3 {
		t.Fatalf("%d segments", len(names))
	}
	for name, content := range segmentFiles(d) {
		if int64(len(content)) > b.segmentBytes {
			t.Fatalf("%s has %d bytes", name, len(content))
		}
	}
	return d, names
}

// TestMissingOrDamagedSegment: a segment in the middle that is gone or
// unreadable is counted to the record, and the ones around it are delivered.
func TestMissingOrDamagedSegment(t *testing.T) {
	for _, what := range []string{"missing", "header", "length", "swapped", "short", "stub", "huge"} {
		t.Run(what, func(t *testing.T) {
			d, names := segments(t)
			raw := d.Files()[names[1]]
			first, _ := segmentNumber(path.Base(names[1]))
			after, _ := segmentNumber(path.Base(names[2]))
			lost, aside := int(after-first), 0 //nolint:gosec // small
			switch what {
			case "missing":
				if err := d.Remove(names[1]); err != nil {
					t.Fatal(err)
				}
			case "header":
				raw[100] ^= 1
				aside = 1
			case "length":
				raw[headerSize] ^= 1
			case "swapped": // the first two records change places
				size := (len(raw) - headerSize) / lost
				a, b := raw[headerSize:headerSize+size], raw[headerSize+size:headerSize+2*size]
				if len(raw) != headerSize+lost*size {
					t.Fatal("records differ in size")
				}
				x := slices.Clone(a)
				copy(a, b)
				copy(b, x)
				lost = 2
			case "stub":
				raw = raw[:100]
				aside = 1
			case "huge":
				raw = append(raw, make([]byte, maxFile)...)
				aside = 1
			case "short":
				raw = raw[:len(raw)-1]
				lost = 1
			}
			if what != "missing" {
				d.Put(names[1], raw)
			}
			b, log := mustOpen(t, d)
			if b.Corrupt() != lost || b.Depth() != 45-lost || log.Len() == 0 {
				t.Fatalf("corrupt %d, depth %d, want %d lost; %s", b.Corrupt(), b.Depth(), lost, log.String())
			}
			c := &core{}
			if err := drain(b, c); err != nil {
				t.Fatal(err)
			}
			if len(c.got) != 45-lost || !slices.IsSorted(c.got) {
				t.Fatalf("delivered %v", c.got)
			}
			kept := 0
			for name := range d.Files() {
				if strings.Contains(name, unreadableDir) {
					kept++
				}
			}
			if kept != aside {
				t.Fatalf("%d files set aside, want %d", kept, aside)
			}
		})
	}
}

// TestLeftoversBeforeThePosition: after a power loss, segments that were
// delivered and deleted can be back, some of them or a part of one. That is no
// damage, and they go.
func TestLeftoversBeforeThePosition(t *testing.T) {
	d, names := segments(t)
	b, _ := mustOpen(t, d)
	old := d.Files()
	if err := drain(b, &core{}); err != nil {
		t.Fatal(err)
	}
	if err := b.Enqueue(ctx, numbered(50, 1)); err != nil {
		t.Fatal(err)
	}
	half := old[names[2]]
	half[100] ^= 1
	d.Put(names[0], old[names[0]])
	d.Put(names[2], half)
	n := len(d.Files()) - 2
	b, log := mustOpen(t, d)
	if b.Corrupt() != 0 || b.Depth() != 1 || log.Len() != 0 || len(d.Files()) != n {
		t.Fatalf("corrupt %d, depth %d, %d files, want %d; %s", b.Corrupt(), b.Depth(), len(d.Files()), n, log.String())
	}
}

// TestLeftoverThatCannotBeDeleted: it is not continued with new records.
func TestLeftoverThatCannotBeDeleted(t *testing.T) {
	d := powerloss.New()
	b, _ := mustOpen(t, d)
	if err := b.Enqueue(ctx, numbered(0, 2)); err != nil {
		t.Fatal(err)
	}
	old := segmentFiles(d)
	b, _ = mustOpen(t, d)
	if err := errors.Join(drain(b, &core{}), b.Enqueue(ctx, numbered(2, 2)), drain(b, &core{})); err != nil {
		t.Fatal(err)
	}
	for name, content := range old {
		d.Put(name, content)
	}
	d.Hook = func(op, name string) error {
		if op == "remove" && strings.HasSuffix(name, segmentSuffix) {
			return syscall.EBUSY
		}
		return nil
	}
	b, _ = mustOpen(t, d)
	if err := b.Enqueue(ctx, numbered(4, 1)); err != nil {
		t.Fatal(err)
	}
	d.Hook = nil
	b, log := mustOpen(t, d)
	c := &core{}
	if err := drain(b, c); err != nil || !slices.Equal(c.got, []int{4}) || log.Len() != 0 {
		t.Fatalf("%v, delivered %v, %s", err, c.got, log.String())
	}
}

// TestDamagedHeaderOfTheOnlySegment: nothing else proves the key, and still it
// is not taken for a wrong one. For an intact one see
// TestSegmentOfAnotherKeyIsRefused.
func TestDamagedHeaderOfTheOnlySegment(t *testing.T) {
	d := powerloss.New()
	b, _ := mustOpen(t, d)
	if err := b.Enqueue(ctx, numbered(0, 1)); err != nil {
		t.Fatal(err)
	}
	for name, content := range segmentFiles(d) {
		for i := range headerSize {
			bad := slices.Clone(content)
			bad[i] ^= 1
			d.Put(name, bad)
			if b, _ := mustOpen(t, d); b.Corrupt() != 1 || b.Depth() != 0 {
				t.Fatalf("byte %d: corrupt %d, depth %d", i, b.Corrupt(), b.Depth())
			}
		}
	}
}

// TestDamageAtTheEnd: when the newest segment is lost, the one before it is not
// continued if it ends with damage itself.
func TestDamageAtTheEnd(t *testing.T) {
	d, names := segments(t)
	before, last := names[len(names)-2], names[len(names)-1]
	raw := d.Files()[before]
	d.Put(before, raw[:headerSize+100])
	raw = d.Files()[last]
	raw[100] ^= 1
	d.Put(last, raw)
	b, _ := mustOpen(t, d)
	if err := b.Enqueue(ctx, numbered(50, 2)); err != nil {
		t.Fatal(err)
	}
	depth := b.Depth()
	_ = b.Close()
	b, _ = mustOpen(t, d)
	c := &core{}
	if err := drain(b, c); err != nil || len(c.got) != depth || !c.has(50) || !c.has(51) {
		t.Fatalf("%v, delivered %v, want %d", err, c.got, depth)
	}
}

// TestDamageAfterOpen: a record that goes bad while the buffer is in use does
// not block the ones behind it, and counts once.
func TestDamageAfterOpen(t *testing.T) {
	d, names := segments(t)
	b, log := mustOpen(t, d)
	raw := d.Files()[names[0]]
	raw[headerSize+frameSize+20] ^= 1
	d.Put(names[0], raw)
	c := &core{}
	for range 3 {
		if _, err := b.Flush(ctx, c, 1); err != nil && b.Corrupt() > 1 {
			t.Fatal(err)
		}
	}
	if err := drain(b, c); err != nil || b.Corrupt() != 1 || len(c.got) != 44 || log.Len() == 0 {
		t.Fatalf("%v, corrupt %d, delivered %v", err, b.Corrupt(), c.got)
	}
}

// TestUnreadableSegmentsAreBounded: they go after 72 hours, or earlier when
// there are too many bytes of them.
func TestUnreadableSegmentsAreBounded(t *testing.T) {
	d := powerloss.New()
	b, _ := mustOpen(t, d)
	if err := fsutil.MkdirAll(d, path.Join(dirOnDisk, unreadableDir), 0o700); err != nil {
		t.Fatal(err)
	}
	now := b.opts.Clock.Now()
	put := func(age time.Duration, size int) string {
		name := fmt.Sprintf("%s/%s/%012d-main-%s", dirOnDisk, unreadableDir, now.Add(-age).Unix(), segmentName(1))
		d.Put(name, make([]byte, size))
		return name
	}
	put(73*time.Hour, 1)
	if mustOpen(t, d); len(filesWithoutReserve(d)) != 0 {
		t.Fatal("still there after 73 hours")
	}
	put(3*time.Hour, 1)
	want := []string{put(2*time.Hour, 24<<20), put(time.Hour, 40<<20)}
	mustOpen(t, d)
	if got := slices.Sorted(maps.Keys(filesWithoutReserve(d))); !slices.Equal(got, want) {
		t.Fatalf("kept %v, want %v", got, want)
	}
}

// TestSetAsideTwiceInOneSecond: two files set aside in the same second under
// the same name are both kept for inspection.
func TestSetAsideTwiceInOneSecond(t *testing.T) {
	d := powerloss.New()
	b, _ := mustOpen(t, d)
	name := mainStream + "-" + segmentName(7)
	for _, content := range []string{"first", "second"} {
		p := path.Join(dirOnDisk, "damaged")
		d.Put(p, []byte(content))
		if err := b.setAside(p, name); err != nil {
			t.Fatal(err)
		}
	}
	var kept []string
	for file, content := range filesWithoutReserve(d) {
		if strings.Contains(file, unreadableDir) {
			kept = append(kept, string(content))
		}
	}
	if slices.Sort(kept); !slices.Equal(kept, []string{"first", "second"}) {
		t.Fatalf("kept %q", kept)
	}
}

// TestStreams: each has its own order, position and held observations; they
// share the size bound and survive a restart.
func TestStreams(t *testing.T) {
	d, c := powerloss.New(), &core{}
	b, _ := mustOpen(t, d)
	ct, err := b.Named("ct")
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(b.Enqueue(ctx, numbered(0, 2)), ct.Enqueue(ctx, numbered(100, 2))); err != nil {
		t.Fatal(err)
	}
	c.off, c.calls = true, 1
	if _, err := ct.Flush(ctx, c, 0); err != nil {
		t.Fatal(err)
	}
	if err := ct.Enqueue(ctx, numbered(102, 1)); !errors.Is(err, submit.ErrWithheld) {
		t.Fatalf("ct: %v", err)
	}
	if err := b.Enqueue(ctx, numbered(2, 1)); err != nil {
		t.Fatalf("main waits for ct: %v", err)
	}
	b, _ = mustOpen(t, d)
	if ct, err = b.Named("ct"); err != nil || ct.Held() != 2 || ct.Depth() != 0 || b.Held() != 0 || b.Depth() != 3 {
		t.Fatalf("%v, ct %d and %d, main %d and %d", err, ct.Held(), ct.Depth(), b.Held(), b.Depth())
	}
	if err := drain(b, c); err != nil || !slices.Equal(c.got, []int{100, 101, 0, 1, 2}) {
		t.Fatalf("%v, delivered %v", err, c.got)
	}
	n := 0
	for ; err == nil; n++ {
		err = ct.Enqueue(ctx, numbered(n, 1))
	}
	if !errors.Is(err, ErrFull) || !errors.Is(b.Enqueue(ctx, numbered(0, 1)), ErrFull) {
		t.Fatalf("the bound is not shared: %v after %d", err, n)
	}
	for _, name := range []string{"", "unreadable", "a.held", "../x", "A", strings.Repeat("a", 49)} {
		if _, err := b.Named(name); err == nil {
			t.Errorf("stream name %q accepted", name)
		}
	}
}

// TestOtherDirectoriesAreLeftAlone: the buffer may be in a directory with other
// content, for example the state directory.
func TestOtherDirectoriesAreLeftAlone(t *testing.T) {
	d := powerloss.New()
	for _, dir := range []string{"spool", "lost+found"} {
		if err := fsutil.MkdirAll(d, path.Join(dirOnDisk, dir), 0o700); err != nil {
			t.Fatal(err)
		}
		d.Put(path.Join(dirOnDisk, dir, ".hidden.json-1"), []byte("x"))
	}
	d.Put(path.Join(dirOnDisk, "identity.json"), []byte("x"))
	before := filesWithoutReserve(d)
	b, log := mustOpen(t, d)
	if len(b.streams) != 1 || log.Len() != 0 || !maps.EqualFunc(before, filesWithoutReserve(d), bytes.Equal) {
		t.Fatalf("streams %v, %s", b.streams, log.String())
	}
}

// TestRecordsBelongToTheirSegment: records under the header of another segment
// are not delivered from there, although key and numbers are the same.
func TestRecordsBelongToTheirSegment(t *testing.T) {
	d := powerloss.New()
	b, _ := mustOpen(t, d)
	ct, _ := b.Named("ct")
	if err := errors.Join(b.Enqueue(ctx, numbered(0, 1)), ct.Enqueue(ctx, numbered(1, 1))); err != nil {
		t.Fatal(err)
	}
	names := slices.Sorted(maps.Keys(segmentFiles(d))) // ct, main
	files := d.Files()
	d.Put(names[1], append(files[names[1]][:headerSize], files[names[0]][headerSize:]...))
	b, _ = mustOpen(t, d)
	if b.Depth() != 0 || b.Corrupt() != 1 || b.streams["ct"].Depth() != 1 {
		t.Fatalf("main %d, corrupt %d", b.Depth(), b.Corrupt())
	}
}

// TestAfterAFailedWrite: what a failed call left at the end of a segment, when
// it cannot be cut off, is not mistaken for the observations of a later call.
func TestAfterAFailedWrite(t *testing.T) {
	d := powerloss.New()
	b, _ := mustOpen(t, d)
	if err := b.Enqueue(ctx, numbered(0, 1)); err != nil {
		t.Fatal(err)
	}
	d.Hook = func(op, _ string) error {
		if op == "sync" || op == "truncate" {
			return syscall.EIO
		}
		return nil
	}
	if err := b.Enqueue(ctx, numbered(1, 5)); !errors.Is(err, syscall.EIO) {
		t.Fatal(err)
	}
	d.Hook = nil
	if err := b.Enqueue(ctx, numbered(10, 1)); err != nil {
		t.Fatal(err)
	}
	b, log := mustOpen(t, d)
	c := &core{}
	if err := drain(b, c); err != nil || !slices.Equal(c.got, []int{0, 10}) || log.Len() != 0 {
		t.Fatalf("%v, delivered %v, %s", err, c.got, log.String())
	}
}

// slow is a core whose first answer takes longer than the buffer keeps
// observations; meanwhile another call drops them.
type slow struct {
	core
	b    *Buffer
	once bool
}

func (s *slow) Submit(ctx context.Context, obs []submit.Observation) (submit.Result, error) {
	if s.once {
		return s.core.Submit(ctx, obs)
	}
	s.once = true
	s.b.opts.Clock.(*clock.Fake).Advance(DefaultMaxAge + time.Hour)
	return submit.Result{}, s.b.Enqueue(ctx, numbered(50, 1))
}

// TestExpiryDuringARequest: the position does not go back to what the late
// answer was for, because the segments up to the newer one are gone.
func TestExpiryDuringARequest(t *testing.T) {
	d, _ := segments(t)
	b, _ := mustOpen(t, d)
	if _, err := b.Flush(ctx, &slow{b: b}, 1); err == nil { // the second request finds no core
		t.Fatal("no error")
	}
	b, log := mustOpen(t, d)
	if b.Depth() != 1 || b.Corrupt() != 0 || log.Len() != 0 {
		t.Fatalf("depth %d, corrupt %d, %s", b.Depth(), b.Corrupt(), log.String())
	}
}

// TestNotAcknowledgedWhenHoldingFails: what cannot be written to the held
// stream stays in the buffer.
func TestNotAcknowledgedWhenHoldingFails(t *testing.T) {
	d := powerloss.New()
	b, _ := mustOpen(t, d)
	if err := b.Enqueue(ctx, numbered(0, 1)); err != nil {
		t.Fatal(err)
	}
	d.Hook = func(_, name string) error {
		if strings.Contains(name, heldSuffix) {
			return errors.New("no space left")
		}
		return nil
	}
	if res, err := b.Flush(ctx, &core{off: true, calls: 1}, 0); err == nil || res.Held != 0 {
		t.Fatalf("the failure was not reported: %+v, %v", res, err)
	}
	d.Hook = nil
	_ = b.Close()
	b, _ = mustOpen(t, d)
	defer func() { _ = b.Close() }()
	if b.Depth() != 1 || b.Held() != 0 {
		t.Fatalf("after a restart: depth %d, held %d", b.Depth(), b.Held())
	}
	c := &core{}
	if err := drain(b, c); err != nil || !c.has(0) {
		t.Fatalf("not delivered afterwards: %v, %v", c.got, err)
	}
}

// TestKeyIsNotKept: only the cipher has it once the buffer is open.
func TestKeyIsNotKept(t *testing.T) {
	if b, _ := mustOpen(t, powerloss.New()); !b.opts.Key.Empty() {
		t.Fatal("the options still hold the key")
	}
}

// deliverAll opens the buffer again and returns what it delivers.
func deliverAll(t *testing.T, d *powerloss.Disk) ([]int, *Buffer, *bytes.Buffer) {
	t.Helper()
	b, log := mustOpen(t, d)
	c := &core{}
	if err := drain(b, c); err != nil {
		t.Fatal(err)
	}
	return c.got, b, log
}

// TestLeftoverOfAFailedSync: a call fills a segment and fails in the directory
// sync of the next one, when that file already has its name. It must go: later
// calls use lower numbers and grow past it. When it cannot go, the numbers go
// on after the segments before it, and it is replaced.
func TestLeftoverOfAFailedSync(t *testing.T) {
	for _, stays := range []bool{false, true} {
		t.Run(fmt.Sprintf("stays %t", stays), func(t *testing.T) { leftoverOfAFailedSync(t, stays) })
	}
}

func leftoverOfAFailedSync(t *testing.T, stays bool) {
	d := powerloss.New()
	b, _ := mustOpen(t, d)
	if err := b.Enqueue(ctx, numbered(0, 1)); err != nil {
		t.Fatal(err)
	}
	d.Hook = func(op, _ string) error {
		if op == "syncdir" {
			return syscall.EMFILE
		}
		if op == "remove" && stays {
			stays = false // only the first time
			return syscall.EIO
		}
		return nil
	}
	if err := b.Enqueue(ctx, numbered(100, 14)); !errors.Is(err, syscall.EMFILE) {
		t.Fatal(err)
	}
	d.Hook = nil
	want := []int{0}
	for i := 100; i < 100+b.Depth()-1; i++ { // what could not be taken back
		want = append(want, i)
	}
	for i := 1; i <= 20; i++ {
		if err := b.Enqueue(ctx, numbered(i, 1)); err != nil {
			t.Fatal(err)
		}
		want = append(want, i)
	}
	if got, b, log := deliverAll(t, d); !slices.Equal(got, want) || b.Corrupt() != 0 || log.Len() != 0 {
		t.Fatalf("delivered %v, corrupt %d, %s", got, b.Corrupt(), log.String())
	}
}

// TestNewestSegmentWithoutARecord: whatever makes it unreadable, it is counted
// and set aside, because the next segment gets the same number. What is written
// after that stays when the older ones are delivered.
func TestNewestSegmentWithoutARecord(t *testing.T) {
	for what, spoil := range map[string]func([]byte) []byte{
		"frame":       func(b []byte) []byte { b[headerSize] ^= 1; return b },
		"empty":       func([]byte) []byte { return nil },
		"in header":   func(b []byte) []byte { return b[:100] },
		"only header": func(b []byte) []byte { return b[:headerSize] },
		"in record":   func(b []byte) []byte { return b[:headerSize+50] },
		"zeros":       func(b []byte) []byte { clear(b[headerSize:]); return b },
	} {
		for _, restart := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, restart %t", what, restart), func(t *testing.T) {
				d, names := segments(t)
				last := names[len(names)-1]
				first, _ := segmentNumber(path.Base(last))
				d.Put(last, spoil(d.Files()[last]))
				b, log := mustOpen(t, d)
				if b.Corrupt() != 1 || log.Len() == 0 {
					t.Fatalf("corrupt %d, %s", b.Corrupt(), log.String())
				}
				if err := b.Enqueue(ctx, numbered(50, 2)); err != nil {
					t.Fatal(err)
				}
				if restart {
					b, _ = mustOpen(t, d)
				}
				c := &core{}
				if err := drain(b, c); err != nil {
					t.Fatal(err)
				}
				if len(c.got) != int(first)+1 || !c.has(50) || !c.has(51) { //nolint:gosec // small
					t.Fatalf("delivered %v", c.got)
				}
			})
		}
	}
}

// TestCutEndIsReported: it may have been confirmed, so it is not passed over in
// silence; it is not counted, because after a power loss it was not.
func TestCutEndIsReported(t *testing.T) {
	for what, spoil := range map[string]func([]byte) []byte{
		"cut":   func(b []byte) []byte { return b[:len(b)-1] },
		"zeros": func(b []byte) []byte { clear(b[(len(b)-1)/512*512:]); return b }, // whole sectors
	} {
		d, names := segments(t)
		last := names[len(names)-1]
		d.Put(last, spoil(d.Files()[last]))
		var log bytes.Buffer
		o := options(d, &log)
		o.Log = slog.New(slog.NewTextHandler(&log, nil))
		b, err := Open(o)
		if err != nil {
			t.Fatal(err)
		}
		if b.Corrupt() != 0 || strings.Count(log.String(), "level=WARN") != 1 || !strings.Contains(log.String(), "file="+path.Base(last)+" bytes=") {
			t.Fatalf("%s: corrupt %d, %s", what, b.Corrupt(), log.String())
		}
	}
}

// TestSegmentOfAnotherKeyIsRefused: an intact segment that the key from the
// credentials does not open stops the buffer, also when others open: the right
// key exists somewhere, and the file must not be thrown away.
func TestSegmentOfAnotherKeyIsRefused(t *testing.T) {
	d, names := segments(t)
	other := powerloss.New()
	o := options(other, &bytes.Buffer{})
	o.Key = credential.NewSecret(strings.Repeat("\x08", KeySize))
	b, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Enqueue(ctx, numbered(0, 45)); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		good := d.Files()[name]
		d.Put(name, other.Files()[name])
		before := d.Files()
		if _, err := Open(options(d, &bytes.Buffer{})); !errors.Is(err, errWrongKey) || !strings.Contains(err.Error(), path.Base(name)) {
			t.Fatalf("%s: %v", name, err)
		}
		if !maps.EqualFunc(before, d.Files(), bytes.Equal) {
			t.Fatalf("%s: the disk changed", name)
		}
		d.Put(name, good)
	}
	if b, log := mustOpen(t, d); b.Depth() != 45 || log.Len() != 0 {
		t.Fatalf("depth %d, %s", b.Depth(), log.String())
	}
}

// TestImpossibleNumbers: a file with a number no stream reaches is damage and
// does not move the numbers on. That holds well below maxNumber, so a damaged
// file at the limit cannot make what is written after it impossible.
func TestImpossibleNumbers(t *testing.T) {
	for _, n := range []uint64{maxLoaded + 1, maxNumber, maxNumber + 1, 1<<64 - 1} {
		d, _ := segments(t)
		d.Put(path.Join(dirOnDisk, mainStream, segmentName(n)), []byte("x"))
		b, _ := mustOpen(t, d)
		if b.Corrupt() != 1 || b.Depth() != 45 {
			t.Fatalf("%d: corrupt %d, depth %d", n, b.Corrupt(), b.Depth())
		}
		if err := b.Enqueue(ctx, numbered(50, 2)); err != nil {
			t.Fatal(err)
		}
		if got, b, _ := deliverAll(t, d); len(got) != 47 || b.Corrupt() != 0 {
			t.Fatalf("%d: delivered %v, corrupt %d", n, got, b.Corrupt())
		}
	}
}

// TestDamageAtTheHighestNumberLeavesRoom: a damaged file at the highest
// number that is read moves the stream there. What is written after it is
// still delivered after a start, also when some of it was delivered before.
func TestDamageAtTheHighestNumberLeavesRoom(t *testing.T) {
	d, _ := segments(t)
	d.Put(path.Join(dirOnDisk, mainStream, segmentName(maxLoaded)), []byte("x"))
	b, _ := mustOpen(t, d)
	c := &core{}
	for _, from := range []int{50, 60} {
		if err := drain(b, c); err != nil {
			t.Fatal(err)
		}
		if err := b.Enqueue(ctx, numbered(from, 2)); err != nil {
			t.Fatal(err)
		}
	}
	if got, b, log := deliverAll(t, d); !slices.Equal(got, []int{60, 61}) || b.Corrupt() != 0 {
		t.Fatalf("delivered %v, corrupt %d; %s", got, b.Corrupt(), log.String())
	}
}

// TestPositionBelongsToItsStream: one that was made up, or comes from another
// stream or owner, is not used, so nothing that waits is taken for delivered.
func TestPositionBelongsToItsStream(t *testing.T) {
	d, _ := segments(t)
	b, _ := mustOpen(t, d)
	seal := func(h header) []byte {
		raw, err := sealHeader(b.key.aead, positionText, h)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	good := header{stream: mainStream, number: 40, epoch: b.epoch, owner: b.owner}
	place, owner, number := good, good, good
	place.stream, owner.owner, number.number = "ct", b.epoch, maxNumber+1
	plain := fsutil.Stamp(positionText, formatNumber)
	plain = addCRC(append(plain, seal(good)[fsutil.StampSize:headerSize-4]...))
	plain[len(plain)-5] ^= 1 // the tag, with a right checksum
	plain = addCRC(plain[:headerSize-4])
	segment, err := sealHeader(b.key.aead, segmentText, good)
	if err != nil {
		t.Fatal(err)
	}
	for what, c := range map[string]struct {
		raw   []byte
		depth int
	}{
		"good": {seal(good), 5}, "other stream": {seal(place), 45}, "other owner": {seal(owner), 45},
		"too high": {seal(number), 45}, "not sealed": {plain, 45}, "header of a segment": {segment, 45},
	} {
		d, _ := segments(t)
		d.Put(path.Join(dirOnDisk, mainStream, positionName), c.raw)
		if b, log := mustOpen(t, d); b.Depth() != c.depth || (log.Len() == 0) != (what == "good") {
			t.Errorf("%s: depth %d, want %d; %s", what, b.Depth(), c.depth, log.String())
		}
	}
	// With nothing waiting it is not needed, and a new key may be used.
	d = powerloss.New()
	b, _ = mustOpen(t, d)
	if err := errors.Join(b.Enqueue(ctx, numbered(0, 1)), drain(b, &core{})); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		var log bytes.Buffer
		o := options(d, &log)
		o.Key = credential.NewSecret(strings.Repeat("\x08", KeySize))
		if b, err = Open(o); err != nil || log.Len() != 0 {
			t.Fatalf("%v, %s", err, log.String())
		}
		if err := b.Enqueue(ctx, numbered(1, 1)); err != nil {
			t.Fatal(err)
		}
	}
	if b.Depth() != 2 {
		t.Fatalf("depth %d", b.Depth())
	}
}

// TestMissingPositionIsReported: delivered observations may be sent again. With
// the position it is known that the first segment was not delivered.
func TestMissingPositionIsReported(t *testing.T) {
	for _, position := range []bool{false, true} {
		d, names := segments(t)
		second, _ := segmentNumber(path.Base(names[1]))
		lost, text := int(second)-1, "damaged or missing" //nolint:gosec // small
		if err := d.Remove(names[0]); err != nil {
			t.Fatal(err)
		}
		if !position {
			lost, text = 0, "position is missing"
			if err := d.Remove(filepath.Join(filepath.Dir(names[0]), positionName)); err != nil {
				t.Fatal(err)
			}
		}
		if b, log := mustOpen(t, d); b.Corrupt() != lost || !strings.Contains(log.String(), text) {
			t.Fatalf("position %t: corrupt %d, %s", position, b.Corrupt(), log.String())
		}
	}
}

// whole is numbered with all that metadata-only mode asks for.
func whole(from, n int) []submit.Observation {
	out := numbered(from, n)
	for i := range out {
		out[i].Outcome = submit.OutcomeReached
		out[i].Adapter = &submit.AdapterEvidence{Source: "osquery", File: &submit.FileDigest{SHA256: strings.Repeat("0a", 32)}}
	}
	return out
}

func hashing(t *testing.T) privacy.Policy {
	t.Helper()
	p, err := privacy.MetadataOnly(privacy.NewKey())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestAnotherModeIsRefused: see TestAnotherOwnerOrKeyIsRefused. What waits stays
// as it is, and goes on when the mode is back. Once nothing waits, any mode may
// use the directory.
func TestAnotherModeIsRefused(t *testing.T) {
	if _, err := Open(Options{Dir: t.TempDir(), Key: options(nil, nil).Key}); !errors.Is(err, privacy.ErrNoPolicy) {
		t.Fatalf("without a mode: %v", err)
	}
	one, two := hashing(t), hashing(t)
	for name, c := range map[string]struct {
		was, is privacy.Policy
		err     error
	}{
		"clear to hashed": {privacy.Full(), one, ErrClearWaits}, // with OwnKeys see TestSwitch
		"hashed to clear": {one, privacy.Full(), ErrOtherMode}, "another key": {one, two, ErrOtherMode},
	} {
		d := powerloss.New()
		open := func(p privacy.Policy) (*Buffer, error) {
			o := options(d, &bytes.Buffer{})
			o.Policy = p
			return Open(o)
		}
		b, err := open(c.was)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Enqueue(ctx, whole(0, 2)); err != nil {
			t.Fatal(err)
		}
		before := d.Files()
		if _, err := open(c.is); !errors.Is(err, c.err) || !maps.EqualFunc(before, d.Files(), bytes.Equal) {
			t.Errorf("%s: %v, or the disk changed", name, err)
		}
		if b, err = open(c.was); err != nil || b.Depth() != 2 {
			t.Fatalf("%s: back again: %v", name, err)
		}
		if err := drain(b, &core{}); err != nil {
			t.Fatal(err)
		}
		if b, err = open(c.is); err != nil || b.Depth() != 0 {
			t.Errorf("%s, nothing waits: %v", name, err)
		}
	}
}

// TestTheClearFormIsTheOldOne: a buffer of a version that had no mode is one of
// the mode that sends names as they are.
func TestTheClearFormIsTheOldOne(t *testing.T) {
	if b, _ := mustOpen(t, powerloss.New()); b.epoch != sha256.Sum256([]byte("full")) {
		t.Errorf("%x", b.epoch)
	}
}

// TestTheBufferHoldsTheForm: the records on the disk are in the form of the
// mode, those that are held for the core's switch too. What has no form is
// counted in the log. A private key is still refused.
func TestTheBufferHoldsTheForm(t *testing.T) {
	const name = "h.example.test"
	d, p := powerloss.New(), hashing(t)
	var log bytes.Buffer
	o := options(d, &log)
	o.Policy, o.Log = p, slog.New(slog.NewTextHandler(&log, nil))
	b, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	none := whole(9, 1)[0]
	none.Outcome = "unknown"
	collected := append(whole(0, 3), none)
	if text, err := json.Marshal(collected[0]); err != nil || !strings.Contains(string(text), name) {
		t.Fatalf("%v: no name in %s", err, text)
	}
	if err := b.Enqueue(ctx, collected); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), privacy.DroppedMessage) || strings.Contains(log.String(), name) || b.Depth() != 3 {
		t.Errorf("depth %d, log: %s", b.Depth(), log.String())
	}
	look := func(where string, s *Stream) {
		t.Helper()
		s.b.mu.Lock()
		obs, damaged, err := s.read(s.pending)
		s.b.mu.Unlock()
		text, jsonErr := json.Marshal(obs)
		if err := errors.Join(err, jsonErr, p.Check(obs)); err != nil || damaged != 0 || len(obs) != 3 || strings.Contains(string(text), name) {
			t.Errorf("%s: %v, %d damaged, %s", where, err, damaged, text)
		}
	}
	look("waiting", b.Stream)
	if _, err := b.Flush(ctx, &core{off: true, calls: 1}, 10); err != nil {
		t.Fatal(err)
	}
	look("held", b.held)
	key := numbered(4, 1)
	key[0].Target.Path = "-----BEGIN " + "PRIVATE" + " KEY-----"
	if err := b.Enqueue(ctx, key); !errors.Is(err, submit.ErrPrivateKeyMaterial) {
		t.Errorf("a private key: %v", err)
	}
}

// TestNoncesDiffer: with a repeated nonce, AES-GCM protects nothing. The same
// observation is written over and over, with restarts.
func TestNoncesDiffer(t *testing.T) {
	d, seen, n := powerloss.New(), map[string]bool{}, 0
	note := func(b []byte) { seen[string(b[:nonceSize])] = true; n++ }
	for range 4 {
		b, _ := mustOpen(t, d)
		for range 5 {
			if err := b.Enqueue(ctx, append(numbered(0, 1), numbered(0, 1)...)); err != nil {
				t.Fatal(err)
			}
		}
		if err := b.ack(b.acked + 1); err != nil {
			t.Fatal(err)
		}
		note(d.Files()[path.Join(dirOnDisk, mainStream, positionName)][fieldsSize:])
	}
	for name, raw := range d.Files() {
		if !strings.HasSuffix(name, segmentSuffix) {
			continue
		}
		note(raw[fieldsSize:])
		for off := int64(headerSize); off < int64(len(raw)); {
			size, _, _, err := frame(bytes.NewReader(raw), off, int64(len(raw)))
			if err != nil || size == 0 {
				t.Fatal(size, err)
			}
			note(raw[off+frameSize:])
			off += frameSize + size
		}
	}
	if n < 40 || len(seen) != n || seen[string(make([]byte, nonceSize))] {
		t.Fatalf("%d different nonces of %d", len(seen), n)
	}
}

// TestSetAsideIsDurable: after a power loss the file is there, and only there.
func TestSetAsideIsDurable(t *testing.T) {
	d, names := segments(t)
	raw := d.Files()[names[1]]
	raw[100] ^= 1
	d.Put(names[1], raw)
	mustOpen(t, d)
	for seed := range uint64(50) {
		n := 0
		for name, content := range d.After(rand.New(rand.NewPCG(1, seed))).Files() { //nolint:gosec // reproducible on purpose
			if bytes.Equal(content, raw) {
				n++
				if !strings.Contains(name, unreadableDir) {
					t.Fatalf("seed %d: still at %s", seed, name)
				}
			}
		}
		if n != 1 {
			t.Fatalf("seed %d: %d files", seed, n)
		}
	}
}

// TestDirectoriesOnDisk runs on the real file system: new directories are
// private, and a link or anything but a regular file is refused, with nothing
// changed and without waiting for it.
func TestDirectoriesOnDisk(t *testing.T) {
	base := t.TempDir()
	o := Options{Dir: filepath.Join(base, "a", "buffer"), Policy: privacy.Full(), Key: credential.NewSecret(strings.Repeat("\x07", KeySize))}
	b, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(b.Enqueue(ctx, numbered(0, 3)), b.Close()); err != nil {
		t.Fatal(err)
	}
	main := filepath.Join(o.Dir, mainStream)
	for _, dir := range []string{filepath.Dir(o.Dir), o.Dir, main} {
		if fi, err := os.Stat(dir); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700 {
			t.Fatalf("%s: %v, %v", dir, fi, err)
		}
	}
	refused := func(name, why string) {
		t.Helper()
		if _, err := Open(o); err == nil || !strings.Contains(err.Error(), name+" is "+why) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for _, name := range []string{mainStream, mainStream + heldSuffix, "ct", unreadableDir} {
		p := filepath.Join(o.Dir, name)
		elsewhere := filepath.Join(base, "elsewhere-"+name)
		if name == mainStream {
			err = os.Rename(p, elsewhere)
		} else {
			err = os.Mkdir(elsewhere, 0o700)
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(elsewhere, p); err != nil {
			t.Skip("no links here: ", err)
		}
		refused(p, "a link")
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		if name == mainStream {
			if err := os.Rename(elsewhere, p); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, name := range []string{segmentName(9), positionName} {
		p := filepath.Join(main, name)
		aside := filepath.Join(base, "aside")
		if err := os.Rename(p, aside); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
		refused(p, "not a regular file")
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(aside, p); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	if b, err = Open(o); err != nil || b.Depth() != 3 {
		t.Fatalf("afterwards: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestLossCountsOnce: damage is reported at one start, not at all of them, and
// does not take up the buffer once everything else is delivered.
func TestLossCountsOnce(t *testing.T) {
	for _, damaged := range [][]int{{0, 1, 2}, {0}, {1}, {2}} {
		d := powerloss.New()
		b, _ := mustOpen(t, d)
		if err := b.Enqueue(ctx, numbered(0, 3)); err != nil {
			t.Fatal(err)
		}
		for name, raw := range segmentFiles(d) {
			for _, i := range damaged {
				raw[b.pending[i].off+nonceSize] ^= 1
			}
			d.Put(name, raw)
		}
		got, b, _ := deliverAll(t, d)
		if len(got) != 3-len(damaged) || b.Corrupt() != len(damaged) || b.used != [2]int64{} {
			t.Fatalf("%v: delivered %v, corrupt %d, %v bytes", damaged, got, b.Corrupt(), b.used)
		}
		if b, _ = mustOpen(t, d); b.Corrupt() != 0 {
			t.Fatalf("%v: %d counted again", damaged, b.Corrupt())
		}
	}
}

// TestLossBeforeALostEnd: the numbers go on after a segment that was set aside,
// so what is missing or unreadable before the last one is counted too.
func TestLossBeforeALostEnd(t *testing.T) {
	d, names := segments(t)
	n := len(names)
	missing, _ := segmentNumber(path.Base(names[n-2]))
	last, _ := segmentNumber(path.Base(names[n-1]))
	if err := d.Remove(names[n-2]); err != nil {
		t.Fatal(err)
	}
	d.Put(names[n-1], []byte("x"))
	b, _ := mustOpen(t, d)
	if want := int(last - missing + 1); b.Corrupt() != want { //nolint:gosec // small
		t.Fatalf("corrupt %d, want %d", b.Corrupt(), want)
	}
	d, _ = segments(t)
	for _, name := range names {
		d.Put(name, []byte("x"))
	}
	if b, _ = mustOpen(t, d); b.Corrupt() != int(last) || b.next != last { //nolint:gosec // small
		t.Fatalf("corrupt %d, next %d; the last segment began with %d", b.Corrupt(), b.next, last)
	}
}

// TestSpaceAfterAFailedCall: a call that filled a segment and failed in the
// next one leaves nothing that is counted after everything is delivered.
func TestSpaceAfterAFailedCall(t *testing.T) {
	d := powerloss.New()
	b, _ := mustOpen(t, d)
	if err := b.Enqueue(ctx, numbered(0, 1)); err != nil {
		t.Fatal(err)
	}
	d.Hook = func(op, _ string) error {
		if op == "create" {
			return syscall.ENOSPC
		}
		return nil
	}
	if err := b.Enqueue(ctx, numbered(100, 14)); !errors.Is(err, syscall.ENOSPC) {
		t.Fatal(err)
	}
	d.Hook = nil
	c := &core{}
	if err := drain(b, c); err != nil || !slices.Equal(c.got, []int{0}) || b.used != [2]int64{} {
		t.Fatalf("%v, delivered %v, %v bytes", err, c.got, b.used)
	}
}

// TestLengthOfARecord: one no record can have is damage, also when its checksum
// is right and the file ends before.
func TestLengthOfARecord(t *testing.T) {
	const smallest = nonceSize + tagSize
	for length, broken := range map[uint32]bool{0: true, smallest - 1: true, smallest: false, maxRecord: false, maxRecord + 1: true, 1<<32 - 1: true} {
		raw := append(addCRC(binary.BigEndian.AppendUint32(nil, length)), bytes.Repeat([]byte{1}, 2*smallest)...)
		n, _, bad, err := frame(bytes.NewReader(raw), 0, int64(len(raw)))
		if err != nil || bad != broken || !broken && n != int64(length) {
			t.Errorf("%d: %d, broken %t, %v", length, n, bad, err)
		}
	}
}
