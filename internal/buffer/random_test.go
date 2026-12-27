package buffer

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"maps"
	"math/rand/v2"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/fsutil/powerloss"
)

var (
	randomRuns = flag.Uint64("buffer.random", 150, "random sequences for each kind of fault")
	randomFrom = flag.Uint64("buffer.seed", 0, "the first seed")
)

// model is what the caller knows: every observation it offered is new, so a
// call after a failed one never repeats it.
type model struct {
	next      int
	confirmed map[int]bool
	offered   map[int]bool
	late      map[int]bool // confirmed after the last damage
}

// randomRun does random calls with faults of one kind and compares what the
// core got with the model; with odd seeds the buffer has its own keys and changes
// them. The kinds are "none", the name of an operation that fails now and
// then, "any" for all of them, "full" for a disk that is full now and
// then, with power losses, "loss" for power losses, or "damage" for changed and cut files.
func randomRun(kind string, seed uint64) error {
	r := rand.New(rand.NewPCG(seed, uint64(len(kind)))) //nolint:gosec // reproducible on purpose
	d, c := powerloss.New(), &core{}
	m := model{confirmed: map[int]bool{}, offered: map[int]bool{}, late: map[int]bool{}}
	var log bytes.Buffer
	faulty := false
	space := &fakeSpace{free: 1 << 40, total: 1 << 40, known: true}
	hook := func(op, _ string) error {
		if kind == "full" && faulty && (op == "create" || op == "write") && r.IntN(4) > 0 {
			return errFull
		}
		if faulty && (op == kind || kind == "any") && r.IntN(4) == 0 {
			return syscall.EIO
		}
		return nil
	}
	d.Hook = hook
	corrupt := 0
	var b *Buffer
	opts, clk := options, newClock()
	if checksPrivate && seed%2 == 1 {
		opts = func(d *powerloss.Disk, log *bytes.Buffer) Options { return ownKeys(d, clk, log) }
	}
	if kind == "full" {
		same := opts
		opts = func(d *powerloss.Disk, log *bytes.Buffer) Options {
			o := same(d, log)
			o.FreeSpace = space.space
			return o
		}
	}
	open := func() error {
		var err error
		if b, err = Open(opts(d, &log)); err != nil && faulty {
			faulty = false
			b, err = Open(opts(d, &log))
		}
		if err == nil {
			corrupt += b.Corrupt()
		}
		return err
	}
	if err := open(); err != nil {
		return err
	}
	stream := func() *Stream {
		if r.IntN(3) > 0 {
			return b.Stream
		}
		s, _ := b.Named("ct")
		return s
	}
	for range 10 + r.IntN(30) {
		faulty = r.IntN(3) == 0
		if kind == "full" {
			space.free = []uint64{0, freeAfterCopy + 2000, 1 << 40}[r.IntN(3)]
		}
		if (kind == "loss" || kind == "full") && r.IntN(6) == 0 {
			d.LoseAt(1 + r.IntN(12))
		}
		switch r.IntN(9) {
		case 8: // refused when the buffer does not make its keys itself
			if r.IntN(3) == 0 {
				clk.Advance(9 * time.Hour)
			}
			before := keysOn(d)
			change := b.Rekey
			if b.KeyChangePending() && r.IntN(2) == 0 {
				change, before = b.FinishRekey, before[:len(before)-1]
			}
			err := change()
			if err == nil && !d.Lost() {
				if err := changed(b, d, before); err != nil {
					return err
				}
			}
			if err != nil && b.closed && !d.Lost() {
				if err := open(); err != nil && !d.Lost() {
					return err
				}
			}
		case 0, 1, 2, 3:
			n := 1 + r.IntN(4)
			if r.IntN(3) == 0 {
				n = 1 + r.IntN(25)
			}
			first := m.next
			m.next += n
			err := stream().Enqueue(ctx, numbered(first, n))
			for i := first; i < first+n; i++ {
				m.offered[i] = true
				if err == nil {
					m.confirmed[i], m.late[i] = true, true
				}
			}
		case 4, 5:
			c.calls, c.off = 1+r.IntN(3), r.IntN(4) == 0
			_, _ = stream().Flush(ctx, c, 1+r.IntN(6))
		case 6:
			c.calls, c.off = 1+r.IntN(4), false
			_, _ = stream().Release(ctx, c, 1+r.IntN(6))
		case 7:
			if kind == "damage" {
				files := d.Files()
				if len(files) > 0 {
					name := slices.Sorted(maps.Keys(files))[r.IntN(len(files))]
					raw := files[name]
					if at := r.IntN(len(raw) + 1); at < len(raw) && r.IntN(3) > 0 {
						raw[at] ^= 1 << r.IntN(8)
					} else {
						raw = raw[:at]
					}
					d.Put(name, raw)
					clear(m.late)
				}
			}
			if err := open(); err != nil && !d.Lost() {
				return err
			}
		}
		if d.Lost() {
			d = d.After(r)
			d.Hook = hook
			if err := open(); err != nil {
				return err
			}
		}
	}
	faulty = false
	d.LoseAt(1 << 40) // not any more
	space.free = 1 << 40
	if err := open(); err != nil {
		return err
	}
	if b.KeyChangePending() {
		return fmt.Errorf("a start with room left the keys %v", keysOn(d))
	}
	if kind != "damage" {
		if n := len(d.Files()[filepath.Join(dirOnDisk, reserveName)]); n != headerSize {
			return fmt.Errorf("the reserve has %d bytes", n)
		}
	}
	if err := drain(b, c); err != nil {
		return err
	}
	must := m.confirmed
	if kind == "damage" {
		must = m.late
	} else if corrupt != 0 || log.Len() != 0 && kind == "none" {
		return fmt.Errorf("%d taken for damage: %s", corrupt, log.String())
	}
	for i := range must {
		if !c.has(i) {
			return fmt.Errorf("observation %d of %d is lost, corrupt %d; %s", i, m.next, corrupt, log.String())
		}
	}
	for _, i := range c.got {
		if !m.offered[i] {
			return fmt.Errorf("observation %d was never offered", i)
		}
	}
	if b.used != [2]int64{} {
		return fmt.Errorf("%v bytes counted in an empty buffer", b.used)
	}
	return nil
}

// changed says what a key change that succeeded left under the keys before.
func changed(b *Buffer, d *powerloss.Disk, before []string) error {
	for _, name := range keysOn(d) {
		if slices.Contains(before, name) {
			return fmt.Errorf("%s is still there", name)
		}
	}
	for _, s := range b.streams {
		for _, s := range []*Stream{s, s.held} {
			for _, seg := range s.segs {
				if seg.key != b.key.number {
					return fmt.Errorf("a segment is under key %d", seg.key)
				}
			}
			if s.positioned && s.positionKey != b.key.number {
				return fmt.Errorf("a position is under key %d", s.positionKey)
			}
		}
	}
	return nil
}

// TestRandomSequences: with the same seeds in every run; more with
//
//	go test ./internal/buffer -run Random -buffer.random 20000 -buffer.seed 1000
func TestRandomSequences(t *testing.T) {
	for _, kind := range []string{"none", "mkdir", "create", "write", "sync", "rename", "remove", "truncate", "syncdir", "open", "read", "readdir", "any", "full", "loss", "damage"} {
		t.Run(kind, func(t *testing.T) {
			var errs []error
			for seed := *randomFrom; seed < *randomFrom+*randomRuns; seed++ {
				if err := randomRun(kind, seed); err != nil {
					errs = append(errs, fmt.Errorf("seed %d: %w", seed, err))
				}
			}
			if len(errs) > 0 {
				t.Fatalf("%d of %d sequences: %.1500s", len(errs), *randomRuns, errors.Join(errs...))
			}
		})
	}
}
