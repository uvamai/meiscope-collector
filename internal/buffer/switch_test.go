package buffer

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"path"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/fsutil/powerloss"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// The tests in this file open a buffer in metadata-only mode in which
// observations with readable names wait.

const readable = "h.example.test" // the host of whole

// theMode is one Policy for all, because it is the same key after a restart.
var theMode = func() privacy.Policy {
	p, err := privacy.MetadataOnly(privacy.NewKey())
	if err != nil {
		panic(err)
	}
	return p
}()

func inTheMode(d *powerloss.Disk, clk clock.Clock, log *bytes.Buffer) Options {
	o := ownKeys(d, clk, log)
	o.Policy = theMode
	return o
}

// clearDisk has 40 readable observations in four parts, and a damaged segment
// that was set aside.
func clearDisk(clk clock.Clock) (*powerloss.Disk, error) {
	d := powerloss.New()
	b, err := Open(ownKeys(d, clk, &bytes.Buffer{}))
	if err != nil {
		return nil, err
	}
	if err := errors.Join(fourPartsOf(b, whole), d.Mkdir(b.opts.Dir+"/"+unreadableDir, 0o700)); err != nil {
		return nil, err
	}
	d.Put(fmt.Sprintf("%s/%s/%012d-main-%s", dirOnDisk, unreadableDir, clk.Now().Unix(), segmentName(1)), []byte("old"))
	return d, nil
}

// numberInTheMode is for core: which observation of whole o was.
func numberInTheMode() func(submit.Observation) int {
	numbers := map[string]int{}
	for i, o := range whole(0, 100) {
		masked, _, err := theMode.Apply([]submit.Observation{o})
		if err != nil || len(masked) != 1 {
			panic(err)
		}
		numbers[masked[0].Target.Path] = i
	}
	return func(o submit.Observation) int {
		if n, ok := numbers[o.Target.Path]; ok && theMode.Check([]submit.Observation{o}) == nil {
			return n
		}
		return -1 // not in the form of the mode
	}
}

var modeNumber = numberInTheMode()

// nothingReadable says whether the disk is as it has to be after a switch: every
// segment and position is of the mode and under the only key, and nothing is
// kept that cannot be read.
func nothingReadable(d *powerloss.Disk) error {
	if k := keysOn(d); len(k) != 1 {
		return fmt.Errorf("keys %v", k)
	}
	b := &Buffer{opts: Options{Dir: dirOnDisk}, fs: d, keys: map[uint32]key{}}
	if _, _, err := b.readKeys(); err != nil {
		return err
	}
	for name, content := range d.Files() {
		text := ""
		switch {
		case strings.Contains(name, unreadableDir):
			return fmt.Errorf("%s is kept", name)
		case strings.HasSuffix(name, segmentSuffix):
			text = segmentText
		case path.Base(name) == positionName:
			text = positionText
		default:
			continue
		}
		if h, err := openHeader(b.keys, text, content); err != nil || h.epoch == clearEpoch {
			return fmt.Errorf("%s: %w, or in the clear", name, err)
		}
	}
	return nil
}

// switched opens the buffer in the mode and says what is wrong with it after a
// switch that may have been interrupted.
func switched(d *powerloss.Disk, clk clock.Clock) error {
	var log bytes.Buffer
	b, err := Open(inTheMode(d, clk, &log))
	if err != nil {
		return err
	}
	if b.Corrupt() != 0 || log.Len() != 0 {
		return fmt.Errorf("taken for damage: %s", log.String())
	}
	if err := nothingReadable(d); err != nil {
		return err
	}
	c := &core{ordered: true, number: modeNumber}
	if err := drain(b, c); err != nil {
		return err
	}
	slices.Sort(c.got)
	if c.got = slices.Compact(c.got); len(c.got) != inFourParts || c.got[0] != 0 {
		return fmt.Errorf("%d observations, want %d: %v", len(c.got), inFourParts, c.got)
	}
	return nil
}

// switchLoss cuts the power at the n-th operation of the first start in the
// mode, and again while the next ones go on.
func switchLoss(n int, seed uint64, hook func(op, name string) error) (over bool, _ error) {
	r := rand.New(rand.NewPCG(uint64(n), seed)) //nolint:gosec // reproducible on purpose
	clk := newClock()
	d, err := clearDisk(clk)
	if err != nil {
		return false, err
	}
	d.Hook = hook
	d.LoseAt(n)
	for i := range 3 {
		_, err := Open(inTheMode(d, clk, &bytes.Buffer{}))
		if i == 0 {
			over = err == nil && !d.Lost()
		}
		d = d.After(r)
		if err == nil { // it could have sent something: the switch is over for good
			if err := nothingReadable(d); err != nil {
				return over, err
			}
		}
		if err := eachSegmentOpens(d); err != nil {
			return over, err
		}
		d.Hook = hook
		d.LoseAt(1 + r.IntN(40))
	}
	return over, switched(d.After(r), clk)
}

// TestSwitch: what waits in the clear is changed to the form of the mode, in
// every stream and held part, under a new key. Nothing is lost or reported as
// damage, and the order stays.
func TestSwitch(t *testing.T) {
	needOwnKeys(t)
	clk := newClock()
	d, err := clearDisk(clk)
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	o := inTheMode(d, clk, &log)
	o.Log = slog.New(slog.NewTextHandler(&log, nil))
	b, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := nothingReadable(d); err != nil {
		t.Error(err)
	}
	if k := keysOn(d); !slices.Equal(k, []string{"key-2"}) {
		t.Errorf("keys %v", k)
	}
	if s := log.String(); !strings.Contains(s, "observations=40") || strings.Contains(s, readable) || strings.Contains(s, "level=ERROR") || strings.Contains(s, "level=WARN") {
		t.Errorf("log: %s", s)
	}
	size := [2]int64{}
	for name, content := range d.Files() {
		if strings.HasSuffix(name, segmentSuffix) {
			if strings.Contains(name, heldSuffix) {
				size[1] += int64(len(content))
			} else {
				size[0] += int64(len(content))
			}
		}
	}
	if b.used != size {
		t.Errorf("%v bytes in use, counted %v", size, b.used)
	}
	c := &core{ordered: true, number: modeNumber}
	if err := errors.Join(b.Enqueue(ctx, nil), drain(b, c)); err != nil || len(c.got) != inFourParts || slices.Contains(c.got, -1) {
		t.Fatalf("%v, delivered %v", err, c.got)
	}

	// The same again, with a start after the switch; that one changes nothing.
	if d, err = clearDisk(clk); err != nil {
		t.Fatal(err)
	}
	collected := clk.Now()
	clk.Advance(time.Hour)
	if _, err := Open(inTheMode(d, clk, &log)); err != nil {
		t.Fatal(err)
	}
	before := d.Files()
	if b, err = Open(inTheMode(d, clk, &log)); err != nil || !maps.EqualFunc(before, d.Files(), bytes.Equal) {
		t.Errorf("the next start: %v, or the disk changed", err)
	}
	for _, s := range b.everyStream() {
		for _, e := range s.pending {
			if !e.at.Equal(collected) {
				t.Errorf("%s: record %d has the time %v, collected at %v", s.name, e.seq, e.at, collected)
			}
		}
	}
	if err := switched(d, clk); err != nil {
		t.Error(err)
	}
}

// TestSwitchOfAnEmptyBuffer: nothing waits, but the disk may keep old data in
// free blocks, and the key that opens it goes too.
func TestSwitchOfAnEmptyBuffer(t *testing.T) {
	needOwnKeys(t)
	d, clk := powerloss.New(), newClock()
	b, _ := openOwn(t, d, clk)
	if err := errors.Join(b.Enqueue(ctx, whole(0, 1)), drain(b, &core{})); err != nil {
		t.Fatal(err)
	}
	for range 2 { // once only
		if _, err := Open(inTheMode(d, clk, &bytes.Buffer{})); err != nil {
			t.Fatal(err)
		}
		if err := nothingReadable(d); err != nil || !slices.Equal(keysOn(d), []string{"key-2"}) {
			t.Errorf("%v, keys %v", err, keysOn(d))
		}
	}
}

// TestSwitchDropsWhatHasNoForm: such an observation is counted in the log and
// not taken for damage, also after a crash before it is passed. Its neighbours
// are delivered.
func TestSwitchDropsWhatHasNoForm(t *testing.T) {
	needOwnKeys(t)
	collect := func(clk clock.Clock) *powerloss.Disk {
		d := powerloss.New()
		b, _ := openOwn(t, d, clk)
		obs := whole(0, 7)
		for _, i := range []int{0, 3, 6} {
			obs[i].Outcome = "unknown"
		}
		if err := b.Enqueue(ctx, obs); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Flush(ctx, &core{calls: 1}, 1); err == nil || b.Depth() != 6 { // the first is delivered
			t.Fatalf("%v, depth %d", err, b.Depth())
		}
		return d
	}
	check := func(b *Buffer, log string) {
		t.Helper()
		if b.Depth() != 4 {
			t.Errorf("depth %d", b.Depth())
		}
		c := &core{number: modeNumber}
		if err := drain(b, c); err != nil || !slices.Equal(c.got, []int{1, 2, 4, 5}) || b.Corrupt() != 0 || strings.Contains(log, "level=ERROR") {
			t.Errorf("%v, delivered %v, corrupt %d, log: %s", err, c.got, b.Corrupt(), log)
		}
	}
	clk := newClock()
	d := collect(clk)
	var log bytes.Buffer
	o := inTheMode(d, clk, &log)
	o.Log = slog.New(slog.NewTextHandler(&log, nil))
	b, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	if s := log.String(); !strings.Contains(s, privacy.DroppedMessage) || !strings.Contains(s, "not_sent.dropped."+string(privacy.NotAllowed)+"=2") || !strings.Contains(s, "observations=6") {
		t.Errorf("log: %s", s)
	}
	check(b, log.String())

	d = collect(clk) // every step of the switch but the last ones
	d.Hook = func(op, name string) error {
		if op == "rename" && path.Base(name) == positionName {
			return errors.New("crash")
		}
		return nil
	}
	if _, err := Open(inTheMode(d, clk, &bytes.Buffer{})); err == nil {
		t.Fatal("the hook was not reached")
	}
	d.Hook = nil
	log.Reset()
	o.fs = d
	if b, err = Open(o); err != nil {
		t.Fatal(err)
	}
	check(b, log.String())
}

// TestSwitchDropsWhatGetsTooLarge: a record of the largest size that gets longer
// is dropped and counted, and the next start does not take it for damage.
func TestSwitchDropsWhatGetsTooLarge(t *testing.T) {
	needOwnKeys(t)
	d, clk := powerloss.New(), newClock()
	o := ownKeys(d, clk, &bytes.Buffer{})
	o.MaxBytes = 64 << 20
	b, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	obs := whole(0, 3)
	size := func(o submit.Observation) int {
		pt, err := json.Marshal(record{At: clk.Now().UTC(), Obs: o})
		if err != nil {
			t.Fatal(err)
		}
		return len(pt)
	}
	obs[1].Target = submit.Target{Kind: submit.KindHostPortSNI, Host: readable, Port: 443, SNI: readable}
	obs[1].Method, obs[1].Outcome, obs[1].Adapter = submit.MethodProbe, submit.OutcomeCertSeen, nil
	masked, _, err := theMode.Apply(obs[1:2])
	if err != nil {
		t.Fatal(err)
	}
	grows := size(masked[0]) - size(obs[1])
	n := (maxPlain + 16 - grows - size(obs[1]) - len(`,"served_chain":[""]`)) / 4 * 3
	leaf := make([]byte, n)                           // one DER sequence
	binary.BigEndian.PutUint32(leaf[1:], uint32(n-5)) //nolint:gosec // less than 16 MiB
	leaf[0], leaf[1] = 0x30, 0x83
	obs[1].ServedChain = [][]byte{leaf}
	if n := size(obs[1]); n > maxPlain || n+grows <= maxPlain || n+grows > maxRecord {
		t.Fatalf("%d bytes and %d more, at most %d", n, grows, maxPlain)
	}
	if err := b.Enqueue(ctx, obs); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	o.Policy = theMode
	o.Log = slog.New(slog.NewTextHandler(&log, nil))
	for range 2 {
		if b, err := Open(o); err != nil || b.Depth() != 2 || b.Corrupt() != 0 {
			t.Fatalf("%v, depth %d, corrupt %d", err, b.Depth(), b.Corrupt())
		}
	}
	if s := log.String(); strings.Count(s, "not_sent.dropped."+string(privacy.TooLarge)+"=1") != 1 || strings.Contains(s, "level=ERROR") {
		t.Errorf("log: %s", s)
	}
}

// TestSwitchWithoutRoom: Open fails, so nothing can be sent, and goes on when
// there is room. This is not so for other key changes (TestRewriteWithoutRoom).
func TestSwitchWithoutRoom(t *testing.T) {
	needOwnKeys(t)
	clk := newClock()
	d, err := clearDisk(clk)
	if err != nil {
		t.Fatal(err)
	}
	space := &fakeSpace{free: 50 << 20, total: 1 << 40, known: true}
	o := inTheMode(d, clk, &bytes.Buffer{})
	o.FreeSpace = space.space
	for range 2 {
		if _, err := Open(o); !errors.Is(err, ErrNoRoom) || !strings.Contains(err.Error(), "nothing is sent") {
			t.Fatalf("without room: %v", err)
		}
		if k := keysOn(d); !slices.Equal(k, []string{"key-1", "key-2"}) {
			t.Fatalf("keys %v", k)
		}
		for name := range d.Files() { // that is room, and may be readable
			if strings.Contains(name, unreadableDir) {
				t.Errorf("%s is kept", name)
			}
		}
	}
	space.free = 10 << 30
	if err := switched(d, clk); err != nil {
		t.Error(err)
	}

	// The position is damaged, so only the segment says that it is readable.
	space.free = 50 << 20
	d = powerloss.New()
	b, _ := openOwn(t, d, clk)
	if err := b.Enqueue(ctx, whole(0, 1)); err != nil {
		t.Fatal(err)
	}
	d.Put(dirOnDisk+"/"+mainStream+"/"+positionName, []byte("damaged"))
	o.fs = d
	if _, err := Open(o); !errors.Is(err, ErrNoRoom) {
		t.Errorf("without room, position damaged: %v", err)
	}

	// The disk gets full at each operation in turn.
	for n, over := 1, false; !over; n++ {
		if d, err = clearDisk(clk); err != nil {
			t.Fatal(err)
		}
		i := 0
		d.Hook = func(op, _ string) error {
			if op != "write" && op != "create" && op != "sync" {
				return nil
			}
			if i++; i >= n {
				return syscall.ENOSPC
			}
			return nil
		}
		_, err := Open(inTheMode(d, clk, &bytes.Buffer{}))
		over = i < n
		d.Hook = nil
		if err == nil {
			err = nothingReadable(d)
		} else {
			err = nil
		}
		if err := errors.Join(err, switched(d, clk)); err != nil {
			t.Fatalf("full at write %d: %v", n, err)
		}
	}
}

// TestSwitchAndAnotherMode: a switch that is not finished is not turned back,
// and does not go on with another key.
func TestSwitchAndAnotherMode(t *testing.T) {
	needOwnKeys(t)
	clk := newClock()
	d, err := clearDisk(clk)
	if err != nil {
		t.Fatal(err)
	}
	renames := 0
	d.Hook = func(op, name string) error {
		if op == "rename" && strings.HasSuffix(name, segmentSuffix) {
			if renames++; renames > 1 {
				return errors.New("crash")
			}
		}
		return nil
	}
	if _, err := Open(inTheMode(d, clk, &bytes.Buffer{})); err == nil || renames != 2 {
		t.Fatalf("%v, %d renames", err, renames)
	}
	d.Hook = nil
	before := d.Files()
	for _, p := range []privacy.Policy{privacy.Full(), hashing(t)} {
		o := inTheMode(d, clk, &bytes.Buffer{})
		o.Policy = p
		if _, err := Open(o); !errors.Is(err, ErrOtherMode) || !maps.EqualFunc(before, d.Files(), bytes.Equal) {
			t.Errorf("%s: %v, or the disk changed", p, err)
		}
	}
	if err := switched(d, clk); err != nil {
		t.Error(err)
	}
}

// TestNothingUnreadableIsKeptInTheMode: a segment that cannot be read is deleted
// and reported; nobody can say what is in it.
func TestNothingUnreadableIsKeptInTheMode(t *testing.T) {
	needOwnKeys(t)
	clk := newClock()
	d, err := clearDisk(clk)
	if err != nil {
		t.Fatal(err)
	}
	name := dirOnDisk + "/ct/" + segmentName(11)
	content := d.Files()[name]
	content[20] ^= 1
	d.Put(name, content)
	d.Hook = func(op, name string) error {
		if op != "remove" && op != "syncdir" && strings.Contains(name, unreadableDir+"/") {
			return fmt.Errorf("%s of %s: it is not even moved there", op, name)
		}
		return nil
	}
	var log bytes.Buffer
	b, err := Open(inTheMode(d, clk, &log))
	if err != nil {
		t.Fatal(err)
	}
	if err := nothingReadable(d); err != nil {
		t.Error(err)
	}
	if ct, _ := b.Named("ct"); ct.Corrupt() == 0 || !strings.Contains(log.String(), "deleted a segment") {
		t.Errorf("corrupt %d, log: %s", ct.Corrupt(), log.String())
	}
}

// TestEveryStream: each Stream that a Buffer reaches is in everyStream, so that
// a change of the key or of the mode leaves none out. A field with a new kind of
// stream fails here until it is in the list.
func TestEveryStream(t *testing.T) {
	b, _ := mustOpen(t, powerloss.New())
	if _, err := b.Named("ct"); err != nil {
		t.Fatal(err)
	}
	listed := map[uintptr]bool{}
	for _, s := range b.everyStream() {
		listed[reflect.ValueOf(s).Pointer()] = true
	}
	if len(listed) != 4 {
		t.Errorf("%d streams listed", len(listed))
	}
	kind, seen := reflect.TypeFor[*Stream](), map[uintptr]bool{}
	var look func(v reflect.Value, at string)
	look = func(v reflect.Value, at string) {
		switch v.Kind() {
		case reflect.Pointer:
			if v.Type() != kind {
				return
			}
			if v.IsNil() {
				if !strings.HasSuffix(at, ".held.held") {
					t.Errorf("%s is nil: make this test fill it", at)
				}
				return
			}
			if !listed[v.Pointer()] {
				t.Errorf("%s is not in everyStream", at)
			}
			if !seen[v.Pointer()] {
				seen[v.Pointer()] = true
				look(v.Elem(), at)
			}
		case reflect.Struct:
			for i := range v.NumField() {
				look(v.Field(i), at+"."+v.Type().Field(i).Name)
			}
		case reflect.Map:
			for _, k := range v.MapKeys() {
				look(v.MapIndex(k), at)
			}
		case reflect.Slice, reflect.Array:
			for i := range v.Len() {
				look(v.Index(i), at)
			}
		default:
		}
	}
	look(reflect.ValueOf(b).Elem(), "Buffer")
	if len(seen) != len(listed) {
		t.Errorf("%d streams reached, %d listed", len(seen), len(listed))
	}
}

// TestALongerFormIsNotDamage: a file with the smallest records that grow the
// most is still one that survey accepts.
func TestALongerFormIsNotDamage(t *testing.T) {
	o := whole(0, 1)[0]
	o.Target = submit.Target{Kind: submit.KindStore, Host: "a", Store: "posix"}
	o.ObservedAt = o.ObservedAt.UTC().Truncate(time.Second)
	o.Adapter = &submit.AdapterEvidence{Source: "osquery"}
	longest := 0.0
	for parts := range 257 { // the longest name is 512 characters
		if parts > 0 {
			o.Target.Store = strings.TrimSuffix(strings.Repeat("a/", parts), "/")
		}
		for _, path := range []string{"", "/a"} {
			o.Target.Path = path
			b := &Buffer{opts: Options{Policy: theMode}}
			pt, err := json.Marshal(record{At: newClock().Now(), Obs: o})
			if err != nil {
				t.Fatal(err)
			}
			longer, _, err := b.inForm(pt)
			if err != nil {
				t.Fatal(err)
			}
			longest = max(longest, float64(recordExtra+len(longer))/float64(recordExtra+len(pt)))
		}
	}
	if longest < 3 || longest*maxSegment > maxFile {
		t.Errorf("a record gets %.2f times as long, a segment then %.0f bytes of at most %d", longest, longest*maxSegment, maxFile)
	}
}

// TestARecordTheGateRefuses: one that an earlier version wrote, before a rule got
// stricter, does not hold up what is behind it. It is counted in the log.
func TestARecordTheGateRefuses(t *testing.T) {
	for name, size := range map[string]int{"with others": 10, "alone": 1} {
		var log bytes.Buffer
		o := options(powerloss.New(), &log)
		o.Policy, o.Log = theMode, slog.New(slog.NewTextHandler(&log, nil))
		b, err := Open(o)
		if err != nil {
			t.Fatal(err)
		}
		old, _, err := theMode.Apply(whole(0, 1))
		if err != nil {
			t.Fatal(err)
		}
		old[0].Outcome = "from before"
		b.mu.Lock()
		err = b.append(old)
		b.mu.Unlock()
		if err := errors.Join(err, b.Enqueue(ctx, whole(1, 5))); err != nil {
			t.Fatal(err)
		}
		c := &core{number: modeNumber}
		if _, err := b.Flush(ctx, c, size); err == nil && size > 1 {
			t.Fatalf("%s: the core cannot be reached, and yet it can", name)
		}
		c.calls = 1 << 30
		res, err := b.Flush(ctx, c, size)
		if err != nil || !slices.Equal(c.got, []int{1, 2, 3, 4, 5}) || res.Sent != 5 || b.Depth() != 0 || b.Corrupt() != 0 {
			t.Errorf("%s: %v, delivered %v, %+v", name, err, c.got, res)
		}
		if n := strings.Count(log.String(), privacy.DroppedMessage); n != 1 {
			t.Errorf("%s: %d lines: %s", name, n, log.String())
		}
	}
}
