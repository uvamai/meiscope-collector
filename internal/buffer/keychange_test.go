package buffer

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/fsutil/powerloss"
	"github.com/uvamai/meiscope-collector/internal/privacy"
)

// TestDamagedFrameStopsTheKeyChange: when the length of a record is damaged
// after the start, the records behind it cannot be reached. A key change must
// not write the segment again without them: it fails, the file stays as it is,
// and the next start counts and reports the loss. No send panics.
func TestDamagedFrameStopsTheKeyChange(t *testing.T) {
	d, clk := powerloss.New(), newClock()
	b, _ := openOwn(t, d, clk)
	if err := b.Enqueue(ctx, numbered(0, 5)); err != nil {
		t.Fatal(err)
	}
	file := dirOnDisk + "/main/" + segmentName(1)
	content := d.Files()[file]
	first := int(binary.BigEndian.Uint32(content[headerSize:]))
	content[headerSize+frameSize+first] ^= 1 // the length of the second record
	d.Put(file, content)

	err := b.Rekey()
	if !errors.Is(err, fsutil.ErrDamaged) || !strings.Contains(err.Error(), segmentName(1)) {
		t.Fatalf("key change: %v", err)
	}
	if !bytes.Equal(d.Files()[file], content) {
		t.Fatal("the damaged segment was replaced")
	}
	c := &core{}
	if err := drain(b, c); !errors.Is(err, errClosed) || len(c.got) != 0 {
		t.Fatalf("after the failed key change: %v, delivered %v", err, c.got)
	}

	b, log := openOwn(t, d, clk)
	if b.Depth() != 1 || b.Corrupt() < 1 || !strings.Contains(log.String(), "records are damaged or missing") {
		t.Fatalf("depth %d, corrupt %d, log %q", b.Depth(), b.Corrupt(), log.String())
	}
	if err := drain(b, c); err != nil || !slices.Equal(c.got, []int{0}) {
		t.Fatalf("%v, delivered %v", err, c.got)
	}
	if k := keysOn(d); !slices.Equal(k, []string{"key-2"}) { // the start finished the change
		t.Fatalf("keys %v", k)
	}
	if err := complete(d, clk, 0); err != nil { // and nothing is counted again
		t.Fatal(err)
	}
}

// TestRecordTooShortToOpen: a body that cannot hold a nonce and a tag is an
// error, also for a reader that did not get it from a checked frame.
func TestRecordTooShortToOpen(t *testing.T) {
	aead, err := newAEAD(bytes.Repeat([]byte{7}, KeySize))
	if err != nil {
		t.Fatal(err)
	}
	s := sealer{aead: aead}
	for _, n := range []int{0, nonceSize - 1, nonceSize + tagSize - 1} {
		body := make([]byte, n)
		if _, err := s.plain(1, body); !errors.Is(err, fsutil.ErrDamaged) {
			t.Errorf("plain, %d bytes: %v", n, err)
		}
		if _, err := s.open(1, body); !errors.Is(err, fsutil.ErrDamaged) {
			t.Errorf("open, %d bytes: %v", n, err)
		}
	}
	sealed, err := s.seal(nil, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := s.plain(1, sealed[frameSize:]); err != nil || len(pt) != 0 {
		t.Errorf("the shortest record: %v", err)
	}
}

// lateFile is a disk on which a file appears right after the buffer has read
// its directory, as if another process had made it.
type lateFile struct {
	*powerloss.Disk
	name    string
	content []byte
}

func (l *lateFile) ReadDir(name string) ([]fs.DirEntry, error) {
	list, err := l.Disk.ReadDir(name)
	if name == dirOnDisk && l.content != nil {
		l.Put(l.name, l.content)
		l.content = nil
	}
	return list, err
}

// TestKeyOfAnotherProcessIsNotOverwritten: a key file that was not there when
// the keys were read stops the start, or the key change, and keeps its content.
func TestKeyOfAnotherProcessIsNotOverwritten(t *testing.T) {
	foreign := bytes.Repeat([]byte{9}, KeySize)
	d, clk := powerloss.New(), newClock()
	needOwnKeys(t)
	o := ownKeys(d, clk, &bytes.Buffer{})
	o.fs = &lateFile{d, dirOnDisk + "/key-1", foreign}
	if _, err := Open(o); err == nil || !strings.Contains(err.Error(), "key-1") {
		t.Fatalf("start: %v", err)
	}
	if got := d.Files()[dirOnDisk+"/key-1"]; !bytes.Equal(got, foreign) {
		t.Fatalf("the key of the other process was replaced: %d bytes", len(got))
	}

	d = powerloss.New()
	b, _ := openOwn(t, d, clk)
	if err := b.Enqueue(ctx, numbered(0, 3)); err != nil {
		t.Fatal(err)
	}
	d.Put(dirOnDisk+"/key-2", foreign)
	if err := b.Rekey(); err == nil || !strings.Contains(err.Error(), "key-2") {
		t.Fatalf("key change: %v", err)
	}
	if got := d.Files()[dirOnDisk+"/key-2"]; !bytes.Equal(got, foreign) {
		t.Fatal("the key of the other process was replaced")
	}
	// A name that cannot be looked at is not taken for a free one.
	_ = d.Remove(dirOnDisk + "/key-2")
	d.Hook = func(op, name string) error {
		if op == "open" && strings.HasSuffix(name, "key-2") {
			return syscall.EIO
		}
		return nil
	}
	err := b.Rekey()
	d.Hook = nil
	if !errors.Is(err, syscall.EIO) || !slices.Equal(keysOn(d), []string{"key-1"}) {
		t.Fatalf("key change: %v, keys %v", err, keysOn(d))
	}
	c := &core{}
	if err := drain(b, c); err != nil || !slices.Equal(c.got, []int{0, 1, 2}) { // nothing was begun
		t.Fatalf("%v, delivered %v", err, c.got)
	}
}

// TestLastKeyNumber: after the last number no key is made, and none under a
// number that was used before.
func TestLastKeyNumber(t *testing.T) {
	d, clk := powerloss.New(), newClock()
	b, _ := openOwn(t, d, clk)
	if err := b.Enqueue(ctx, numbered(0, 3)); err != nil {
		t.Fatal(err)
	}
	b.lastKey = 1<<32 - 1
	if err := b.Rekey(); err == nil || !strings.Contains(err.Error(), "no key number is left") {
		t.Fatalf("key change: %v", err)
	}
	if k := keysOn(d); !slices.Equal(k, []string{"key-1"}) {
		t.Fatalf("keys %v", k)
	}
	if err := complete(d, clk, 3); err != nil {
		t.Fatal(err)
	}
}

// withKeyNumber returns a segment whose header is intact and names a key
// that nobody has.
func withKeyNumber(t *testing.T, number uint32) []byte {
	t.Helper()
	d, clk := powerloss.New(), newClock()
	b, _ := openOwn(t, d, clk)
	if err := b.Enqueue(ctx, numbered(0, 2)); err != nil {
		t.Fatal(err)
	}
	content := d.Files()[dirOnDisk+"/main/"+segmentName(1)]
	binary.BigEndian.PutUint32(content[fsutil.StampSize+maxStreamName+8:], number)
	copy(content, addCRC(content[:headerSize-4:headerSize-4]))
	return content
}

// TestSegmentThatNamesTheHighestKeyNumber: a segment that no key opens costs
// its own records and the number it names, not the numbers below it. So one
// that names the last possible number does not stop the start or a key change.
func TestSegmentThatNamesTheHighestKeyNumber(t *testing.T) {
	const highest = 1<<32 - 1
	planted := withKeyNumber(t, highest)
	aside := func(d *powerloss.Disk) (n int) {
		for name := range d.Files() {
			if strings.Contains(name, unreadableDir) && strings.HasSuffix(name, segmentSuffix) {
				n++
			}
		}
		return n
	}

	// A buffer without a key.
	d, clk := powerloss.New(), newClock()
	if err := fsutil.MkdirAll(d, dirOnDisk+"/main", 0o700); err != nil {
		t.Fatal(err)
	}
	d.Put(dirOnDisk+"/main/"+segmentName(1), planted)
	b, _ := openOwn(t, d, clk)
	if b.Corrupt() != 2 || aside(d) != 1 || !slices.Equal(keysOn(d), []string{"key-1"}) {
		t.Fatalf("corrupt %d, set aside %d, keys %v", b.Corrupt(), aside(d), keysOn(d))
	}
	b, _ = openOwn(t, d, clk)
	if err := b.Rekey(); err != nil || b.Corrupt() != 0 || !slices.Equal(keysOn(d), []string{"key-2"}) {
		t.Fatalf("second start: %v, corrupt %d, keys %v", err, b.Corrupt(), keysOn(d))
	}

	// A buffer with a key and data; the key change follows without a restart.
	d = powerloss.New()
	b, _ = openOwn(t, d, clk)
	if err := b.Enqueue(ctx, numbered(0, 3)); err != nil {
		t.Fatal(err)
	}
	if err := fsutil.MkdirAll(d, dirOnDisk+"/ct", 0o700); err != nil {
		t.Fatal(err)
	}
	d.Put(dirOnDisk+"/ct/"+segmentName(1), planted)
	b, _ = openOwn(t, d, clk)
	if b.Depth() != 3 || aside(d) != 1 {
		t.Fatalf("depth %d, set aside %d", b.Depth(), aside(d))
	}
	if err := b.Rekey(); err != nil || !slices.Equal(keysOn(d), []string{"key-2"}) {
		t.Fatalf("key change: %v, keys %v", err, keysOn(d))
	}
	if err := complete(d, clk, 3); err != nil {
		t.Fatal(err)
	}

	// The number that a segment names is not given to a new key while the
	// segment could still be there.
	d = powerloss.New()
	if err := fsutil.MkdirAll(d, dirOnDisk+"/main", 0o700); err != nil {
		t.Fatal(err)
	}
	d.Put(dirOnDisk+"/main/"+segmentName(1), withKeyNumber(t, 1))
	openOwn(t, d, clk)
	if k := keysOn(d); !slices.Equal(k, []string{"key-2"}) {
		t.Fatalf("keys %v", k)
	}
}

// TestCountOfAnUnopenedSegment: while the position can be read, the number of
// lost records is exact, and the log does not call it an upper bound.
func TestCountOfAnUnopenedSegment(t *testing.T) {
	d, other, clk := powerloss.New(), powerloss.New(), newClock()
	for _, disk := range []*powerloss.Disk{d, other} {
		b, _ := openOwn(t, disk, clk)
		if err := fourParts(b); err != nil {
			t.Fatal(err)
		}
	}
	file := dirOnDisk + "/main/" + segmentName(11)
	d.Put(file, other.Files()[file])
	b, log := openOwn(t, d, clk)
	if b.Corrupt() != 10 || !strings.Contains(log.String(), "records are damaged or missing") || strings.Contains(log.String(), "at most") {
		t.Fatalf("corrupt %d, log %s", b.Corrupt(), log.String())
	}
}

// TestOwnKeysNeedPrivateFiles: where nothing shows who may read a key file,
// the buffer does not keep keys.
func TestOwnKeysNeedPrivateFiles(t *testing.T) {
	if checksPrivate {
		t.Skip("this system shows it")
	}
	if _, err := Open(Options{Dir: t.TempDir(), Policy: privacy.Full(), OwnKeys: true}); !errors.Is(err, errNoOwnKeys) {
		t.Fatal(err)
	}
}
