package buffer

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/fsutil/powerloss"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// The tests in this file open a buffer in which observations of another privacy
// mode or hostname key wait, and which may let them go.

// otherMode has another key than theMode.
var otherMode = func() privacy.Policy {
	p, err := privacy.MetadataOnly(privacy.NewKey())
	if err != nil {
		panic(err)
	}
	return p
}()

// modes returns the options of a buffer that makes its keys itself, or not.
func modes(own bool, d *powerloss.Disk, clk clock.Clock, log *bytes.Buffer, p privacy.Policy) Options {
	o := options(d, log)
	if own {
		o = ownKeys(d, clk, log)
	}
	o.Clock, o.Policy, o.Log = clk, p, slog.New(slog.NewTextHandler(log, nil))
	return o
}

// hashedDisk has 36 observations of theMode that wait in four parts; 4 more of the
// last part were delivered.
func hashedDisk(own bool, clk clock.Clock) (*powerloss.Disk, error) {
	d := powerloss.New()
	b, err := Open(modes(own, d, clk, &bytes.Buffer{}, theMode))
	if err != nil {
		return nil, err
	}
	if err := fourPartsOf(b, whole); err != nil {
		return nil, err
	}
	if _, err := b.Flush(ctx, &core{calls: 1}, 4); err == nil || b.Depth() != 6 {
		return nil, fmt.Errorf("%d wait: %w", b.Depth(), err)
	}
	return d, b.Close()
}

func segmentsOn(d *powerloss.Disk) (n int) {
	for name := range d.Files() {
		if strings.HasSuffix(name, segmentSuffix) {
			n++
		}
	}
	return n
}

// onlyTheNew says what is wrong with a buffer that has let everything go: new
// observations, in the form of p, are all that is sent.
func onlyTheNew(own bool, d *powerloss.Disk, clk clock.Clock, p privacy.Policy) error {
	var log bytes.Buffer
	o := modes(own, d, clk, &log, p)
	o.BeforeDiscard = func() error { return nil }
	b, err := Open(o)
	if err != nil {
		return err
	}
	for _, s := range b.everyStream() {
		if len(s.pending) != 0 || s.corrupt != 0 {
			return fmt.Errorf("%s: %d wait, %d damaged", s.name, len(s.pending), s.corrupt)
		}
	}
	if err := errors.Join(b.Enqueue(ctx, whole(100, 3)), b.Close()); err != nil {
		return err
	}
	log.Reset()
	if b, err = Open(modes(own, d, clk, &log, p)); err != nil {
		return err
	}
	if b.Depth() != 3 || log.Len() != 0 {
		return fmt.Errorf("%d wait after the next start, log: %s", b.Depth(), log.String())
	}
	c := &core{number: func(o submit.Observation) int {
		if p.Check([]submit.Observation{o}) != nil {
			return -1
		}
		return 1
	}}
	if err := drain(b, c); err != nil || fmt.Sprint(c.got) != "[1 1 1]" {
		return fmt.Errorf("sent %v: %w", c.got, err)
	}
	return nil
}

// TestDiscard: with another key, or without the mode, what waits is deleted in
// every stream and held part, after the caller was asked once, and counted without
// what was delivered. When the caller cannot make durable that it is read again,
// or the buffer is of another owner, nothing is deleted.
func TestDiscard(t *testing.T) {
	for name, p := range map[string]privacy.Policy{"another key": otherMode, "clear": privacy.Full()} {
		for _, own := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, own keys %v", name, own), func(t *testing.T) {
				clk := newClock()
				d, err := hashedDisk(own, clk)
				if err != nil {
					t.Fatal(err)
				}
				before := d.Files()
				var log bytes.Buffer
				o := modes(own, d, clk, &log, p)
				asked := 0
				no := errors.New("the cursors cannot be written")
				o.BeforeDiscard = func() error { asked++; return no }
				if _, err := Open(o); !errors.Is(err, no) || !errors.Is(err, ErrDiscard) || asked != 1 || !maps.EqualFunc(before, d.Files(), bytes.Equal) {
					t.Errorf("refused by the caller: %v, asked %d times, or the disk changed", err, asked)
				}
				other := o
				other.Owner = "another"
				if _, err := Open(other); !errors.Is(err, ErrOtherOwner) || asked != 1 || !maps.EqualFunc(before, d.Files(), bytes.Equal) {
					t.Errorf("another owner: %v, asked %d times, or the disk changed", err, asked)
				}
				log.Reset()
				o.BeforeDiscard = func() error {
					asked++
					if !maps.EqualFunc(before, d.Files(), bytes.Equal) {
						t.Error("something was changed before the caller was asked")
					}
					return nil
				}
				b, err := Open(o)
				if err != nil || asked != 2 {
					t.Fatalf("%v, asked %d times", err, asked)
				}
				if n := segmentsOn(d); n != 0 {
					t.Errorf("%d segments are left", n)
				}
				for stream, n := range map[string]int{"main": 6, "main.held": 10, "ct": 10, "ct.held": 10} {
					if want := fmt.Sprintf("stream=%s observations=%d\n", stream, n); strings.Count(log.String(), want) != 1 {
						t.Errorf("%q is not once in the log", want)
					}
				}
				if s := log.String(); strings.Count(s, DiscardedMessage) != 4 || strings.Contains(s, "level=ERROR") || strings.Contains(s, "h1:") {
					t.Errorf("log: %s", s)
				}
				if err := b.Close(); err != nil {
					t.Fatal(err)
				}
				o.BeforeDiscard = func() error { t.Error("asked again"); return nil }
				if b, err = Open(o); err != nil {
					t.Fatal(err)
				}
				if err := errors.Join(b.Close(), onlyTheNew(own, d, clk, p)); err != nil {
					t.Error(err)
				}
			})
		}
	}
}

// TestReadableOnesAreNotDiscarded: from before the mode they can be brought into
// its form, or wait for the earlier mode, as without BeforeDiscard.
func TestReadableOnesAreNotDiscarded(t *testing.T) {
	clk := newClock()
	for _, own := range []bool{false, true} {
		d := powerloss.New()
		b, err := Open(modes(own, d, clk, &bytes.Buffer{}, privacy.Full()))
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(b.Enqueue(ctx, whole(0, 5)), b.Close()); err != nil {
			t.Fatal(err)
		}
		o := modes(own, d, clk, &bytes.Buffer{}, theMode)
		o.BeforeDiscard = func() error { t.Error("asked"); return nil }
		switch b, err := Open(o); {
		case own && (err != nil || b.Depth() != 5):
			t.Errorf("own keys: %v", err)
		case !own && !errors.Is(err, ErrClearWaits):
			t.Errorf("a key from the credentials: %v", err)
		}
	}
}

// discardLoss cuts the power at the n-th operation of the first start with another
// key, and again while the next ones go on.
func discardLoss(own bool, n int, p privacy.Policy) (over bool, _ error) {
	r := rand.New(rand.NewPCG(uint64(n), 1)) //nolint:gosec // reproducible on purpose
	clk := newClock()
	d, err := hashedDisk(own, clk)
	if err != nil {
		return false, err
	}
	all := segmentsOn(d)
	asked := false
	d.LoseAt(n)
	for i := range 3 {
		o := modes(own, d, clk, &bytes.Buffer{}, p)
		o.BeforeDiscard = func() error { asked = true; return nil }
		_, err := Open(o)
		if i == 0 {
			over = err == nil && !d.Lost()
		}
		d = d.After(r)
		if left := segmentsOn(d); left < all && !asked || err == nil && left != 0 {
			return over, fmt.Errorf("%d of %d segments are left, asked %v, %w", left, all, asked, err)
		}
		d.LoseAt(1 + r.IntN(20))
	}
	return over, onlyTheNew(own, d.After(r), clk, p)
}

// TestDiscardWithAPowerLoss: at any moment. Nothing is deleted before the caller was
// asked, nothing comes back after a start that worked, and in the end only what is
// new is sent.
func TestDiscardWithAPowerLoss(t *testing.T) {
	for _, p := range []privacy.Policy{otherMode, privacy.Full()} {
		for _, own := range []bool{false, true} {
			n := 1
			for over := false; !over; n++ {
				var err error
				if over, err = discardLoss(own, n, p); err != nil {
					t.Fatalf("own keys %v, operation %d: %v", own, n, err)
				}
			}
			if n < 6 {
				t.Errorf("over after %d operations: nothing was interrupted", n)
			}
		}
	}
}

// TestDiscardThatFails: a segment that cannot be deleted stops the start, and the
// next one goes on.
func TestDiscardThatFails(t *testing.T) {
	for _, op := range []string{"remove", "syncdir"} {
		clk := newClock()
		d, err := hashedDisk(true, clk)
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		d.Hook = func(o, _ string) error {
			if o == op {
				if calls++; calls == 2 {
					return errors.New("no")
				}
			}
			return nil
		}
		o := modes(true, d, clk, &bytes.Buffer{}, otherMode)
		o.BeforeDiscard = func() error { return nil }
		if _, err := Open(o); err == nil || !strings.Contains(err.Error(), "could not be dropped, so nothing is sent or collected") {
			t.Errorf("%s: %v (%d calls)", op, err, calls)
		}
		d.Hook = nil
		if err := onlyTheNew(true, d, clk, otherMode); err != nil {
			t.Errorf("%s: %v", op, err)
		}
	}
}

// mixedDisk has readable observations in four parts, 36 of which wait, and a switch
// to theMode that was cut at the n-th operation: a stream can have segments of both.
func mixedDisk(clk clock.Clock, n int) (d *powerloss.Disk, over bool, _ error) {
	d = powerloss.New()
	b, err := Open(modes(true, d, clk, &bytes.Buffer{}, privacy.Full()))
	if err != nil {
		return nil, false, err
	}
	if err := fourPartsOf(b, whole); err != nil {
		return nil, false, err
	}
	if _, err := b.Flush(ctx, &core{calls: 1}, 4); err == nil || b.Depth() != 6 {
		return nil, false, fmt.Errorf("%d wait: %w", b.Depth(), err)
	}
	if err := b.Close(); err != nil {
		return nil, false, err
	}
	d.LoseAt(n)
	if b, err := Open(modes(true, d, clk, &bytes.Buffer{}, theMode)); err == nil {
		_ = b.Close()
	}
	over = !d.Lost()
	return d.After(rand.New(rand.NewPCG(uint64(n), 1))), over, nil //nolint:gosec // reproducible on purpose
}

var counted = regexp.MustCompile(`stream=\S+ observations=(\d+)`)

// TestDiscardBesideReadableOnes: a switch to the mode was cut, and then the key was
// changed. In the same stream some segments are dropped and others brought into the
// present form. Each observation is one or the other, the dropped ones are counted
// once and not as damage, and what stays is sent in its order.
func TestDiscardBesideReadableOnes(t *testing.T) {
	clk := newClock()
	mixed := 0 // times that one stream had both
	for n, over := 1, false; !over; n++ {
		d, last, err := mixedDisk(clk, n)
		if err != nil {
			t.Fatal(err)
		}
		over = last
		kinds := kindsOn(t, d)
		before, keys := segmentsOn(d), fmt.Sprint(keysOn(d))
		var log bytes.Buffer
		o := modes(true, d, clk, &log, otherMode)
		o.BeforeDiscard = func() error {
			// Not even a key for the readable ones, or each start that fails leaves one.
			if segmentsOn(d) != before || fmt.Sprint(keysOn(d)) != keys || fmt.Sprint(kindsOn(t, d)) != fmt.Sprint(kinds) {
				t.Errorf("operation %d: something was changed before the caller was asked", n)
			}
			return nil
		}
		b, err := Open(o)
		if err != nil {
			t.Fatalf("operation %d: %v", n, err)
		}
		waiting, dropped := 0, 0
		for _, s := range b.everyStream() {
			waiting += len(s.pending)
			if s.corrupt != 0 {
				t.Errorf("operation %d: %s: %d taken for damage", n, s.name, s.corrupt)
			}
		}
		told := log.String()
		for _, line := range strings.Split(told, "\n") {
			if m := counted.FindStringSubmatch(line); m != nil && strings.Contains(line, DiscardedMessage) {
				k, _ := strconv.Atoi(m[1])
				dropped += k
			}
		}
		if waiting+dropped != 36 || strings.Contains(told, "level=ERROR") {
			t.Errorf("operation %d: %d wait and %d were dropped, want 36 together\n%s", n, waiting, dropped, told)
		}
		for _, k := range kinds {
			if k == "both" {
				mixed++
			}
		}
		c := &core{ordered: true, number: func(o submit.Observation) int {
			if otherMode.Check([]submit.Observation{o}) != nil {
				return -1
			}
			return otherNumber(o)
		}}
		if err := drain(b, c); err != nil || slices.Contains(c.got, -1) || len(c.got) != waiting {
			t.Errorf("operation %d: %d sent of %d: %v", n, len(c.got), waiting, err)
		}
	}
	if mixed == 0 {
		t.Error("no stream had both kinds, so this shows nothing")
	}
}

// otherNumber is modeNumber for otherMode.
var otherNumber = func() func(submit.Observation) int {
	numbers := map[string]int{}
	for i, o := range whole(0, 100) {
		masked, _, err := otherMode.Apply([]submit.Observation{o})
		if err != nil || len(masked) != 1 {
			panic(err)
		}
		numbers[masked[0].Target.Path] = i
	}
	return func(o submit.Observation) int {
		if n, ok := numbers[o.Target.Path]; ok {
			return n
		}
		return -1
	}
}()

// kindsOn says for each stream whether its segments are readable, hashed or both.
func kindsOn(t *testing.T, d *powerloss.Disk) map[string]string {
	t.Helper()
	b := &Buffer{opts: Options{Dir: dirOnDisk}, fs: d, keys: map[uint32]key{}}
	if _, _, err := b.readKeys(); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]string{}
	for name, content := range d.Files() {
		if !strings.HasSuffix(name, segmentSuffix) {
			continue
		}
		h, err := openHeader(b.keys, segmentText, content)
		if err != nil {
			t.Fatal(err)
		}
		kind := "hashed"
		if h.epoch == clearEpoch {
			kind = "readable"
		}
		if was := kinds[h.stream]; was != "" && was != kind {
			kind = "both"
		}
		kinds[h.stream] = kind
	}
	return kinds
}

// TestDiscardKeepsThePosition: what comes next is numbered on from the last record
// that was delivered, and not from the beginning again.
func TestDiscardKeepsThePosition(t *testing.T) {
	clk := newClock()
	d, err := hashedDisk(true, clk)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Open(modes(true, d, clk, &bytes.Buffer{}, theMode))
	if err != nil {
		t.Fatal(err)
	}
	acked := b.acked
	if err := b.Close(); err != nil || acked < 4 {
		t.Fatalf("delivered up to %d, %v", acked, err)
	}
	o := modes(true, d, clk, &bytes.Buffer{}, otherMode)
	o.BeforeDiscard = func() error { return nil }
	for range 2 {
		if b, err = Open(o); err != nil {
			t.Fatal(err)
		}
		if b.acked != acked || b.next != acked+1 {
			t.Errorf("delivered up to %d and next %d, want %d and %d", b.acked, b.next, acked, acked+1)
		}
		if err := b.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestDiscardOfASegmentInTheWrongPlace: it is of the other key too, so it goes, but
// nobody can say what of it waited.
func TestDiscardOfASegmentInTheWrongPlace(t *testing.T) {
	for _, own := range []bool{false, true} {
		clk := newClock()
		d, err := hashedDisk(own, clk)
		if err != nil {
			t.Fatal(err)
		}
		for name, content := range d.Files() {
			if strings.HasSuffix(name, segmentSuffix) && path.Base(path.Dir(name)) == mainStream {
				d.Put(path.Join(dirOnDisk, "ct", segmentName(900)), content)
			}
		}
		var log bytes.Buffer
		o := modes(own, d, clk, &log, otherMode)
		o.BeforeDiscard = func() error { return nil }
		b, err := Open(o)
		if err != nil {
			t.Fatal(err)
		}
		if n := segmentsOn(d); n != 0 {
			t.Errorf("own keys %v: %d segments are left", own, n)
		}
		if s := log.String(); !strings.Contains(s, "stream=ct observations=10\n") || strings.Contains(s, "level=ERROR") {
			t.Errorf("own keys %v: %s", own, s)
		}
		if err := errors.Join(b.Close(), onlyTheNew(own, d, clk, otherMode)); err != nil {
			t.Errorf("own keys %v: %v", own, err)
		}
	}
}

// TestDiscardCountsObservationsOnly: a record whose observation was dropped before,
// because it has no form in the mode, is not dropped once more.
func TestDiscardCountsObservationsOnly(t *testing.T) {
	clk, d := newClock(), powerloss.New()
	b, err := Open(modes(true, d, clk, &bytes.Buffer{}, privacy.Full()))
	if err != nil {
		t.Fatal(err)
	}
	obs := whole(0, 7)
	obs[2].Outcome, obs[5].Outcome = "unknown", "unknown"
	if err := errors.Join(b.Enqueue(ctx, obs), b.Close()); err != nil {
		t.Fatal(err)
	}
	if b, err = Open(modes(true, d, clk, &bytes.Buffer{}, theMode)); err != nil || b.Depth() != 5 {
		t.Fatalf("%v, %d wait", err, b.Depth())
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	o := modes(true, d, clk, &log, otherMode)
	o.BeforeDiscard = func() error { return nil }
	if _, err := Open(o); err != nil || !strings.Contains(log.String(), "stream=main observations=5\n") {
		t.Errorf("%v: %s", err, log.String())
	}
}

// TestDiscardThatCannotRead: any read that fails stops the start before the first
// deletion, so that no count is too low without a word.
func TestDiscardThatCannotRead(t *testing.T) {
	clk := newClock()
	failed := 0
	for n := 1; ; n++ {
		d, err := hashedDisk(true, clk)
		if err != nil {
			t.Fatal(err)
		}
		before, reads := segmentsOn(d), 0
		d.Hook = func(op, name string) error {
			if op == "read" && strings.HasSuffix(name, segmentSuffix) {
				if reads++; reads == n {
					return errors.New("no")
				}
			}
			return nil
		}
		asked := false
		o := modes(true, d, clk, &bytes.Buffer{}, otherMode)
		o.BeforeDiscard = func() error { asked = true; return nil }
		_, err = Open(o)
		if reads < n {
			if err != nil {
				t.Errorf("nothing failed: %v", err)
			}
			break
		}
		failed++
		if err == nil || asked || segmentsOn(d) != before {
			t.Fatalf("read %d: %v, asked %v, %d of %d segments left", n, err, asked, segmentsOn(d), before)
		}
	}
	if failed < 30 {
		t.Errorf("only %d reads failed", failed)
	}
}
