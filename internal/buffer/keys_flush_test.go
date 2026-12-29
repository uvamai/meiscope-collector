package buffer

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/fsutil/powerloss"
)

// nameLossDisk is a powerloss.Disk on which a name that was written out can
// still be lost, as on Windows: it implements fsutil.NameSyncer, and SyncName
// answers syncName, or ErrNotFlushed while refuse is set.
type nameLossDisk struct {
	*powerloss.Disk
	// syncName, when set, answers SyncName; otherwise the name is made durable.
	syncName func(path string) error
	calls    int
}

func (n *nameLossDisk) SyncName(path string) error {
	n.calls++
	if n.syncName != nil {
		return n.syncName(path)
	}
	return n.Disk.SyncDir(filepath.Dir(path))
}

// refuse returns a SyncName that answers ErrNotFlushed for every path.
func (n *nameLossDisk) refuse() {
	n.syncName = func(string) error { return fmt.Errorf("%w: the file is in use", fsutil.ErrNotFlushed) }
}

// openNameLoss opens a buffer whose names can be lost, so a key change has to
// confirm each name on the disk before it removes an old key.
func openNameLoss(t *testing.T) (*Buffer, *nameLossDisk) {
	t.Helper()
	d := &nameLossDisk{Disk: powerloss.New()}
	o := ownKeys(d.Disk, newClock(), &bytes.Buffer{})
	o.fs = d
	b, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	return b, d
}

// TestKeyNameNotFlushedKeepsTheOldKey: when the name of a new key cannot be
// made durable, the previous key stays current, KeyChangePending stays true and
// a later FinishRekey goes on with the same new key once the name is there.
func TestKeyNameNotFlushedKeepsTheOldKey(t *testing.T) {
	b, d := openNameLoss(t)
	if err := b.Enqueue(ctx, numbered(0, 3)); err != nil {
		t.Fatal(err)
	}
	d.refuse()
	if err := b.Rekey(); !errors.Is(err, ErrNoRoom) {
		t.Fatalf("Rekey: %v", err)
	}
	if !b.KeyChangePending() {
		t.Fatal("the key change is not pending")
	}
	if k := keysOn(d.Disk); !slices.Equal(k, []string{"key-1", "key-2"}) {
		t.Fatalf("keys %v", k) // the old key is kept, the new one waits
	}
	// The old key still opens what was written: nothing was moved to the new key.
	c := &core{}
	if err := drain(b, c); err != nil || !slices.Equal(c.got, []int{0, 1, 2}) {
		t.Fatalf("%v, delivered %v", err, c.got)
	}

	// Once the name can be written out, FinishRekey goes on and ends the change.
	d.syncName = nil
	if err := b.FinishRekey(); err != nil {
		t.Fatal(err)
	}
	if b.KeyChangePending() || !slices.Equal(keysOn(d.Disk), []string{"key-2"}) {
		t.Fatalf("pending %v, keys %v", b.KeyChangePending(), keysOn(d.Disk))
	}
}

// TestKeyNameFlushRetries: a name that is refused for a moment is tried again
// within the wait, so a transient refusal does not stop the change.
func TestKeyNameFlushRetries(t *testing.T) {
	b, d := openNameLoss(t)
	if err := b.Enqueue(ctx, numbered(0, 3)); err != nil {
		t.Fatal(err)
	}
	refused := 0
	d.syncName = func(path string) error {
		if refused++; refused <= 2 {
			return fmt.Errorf("%w: in use", fsutil.ErrNotFlushed)
		}
		return d.Disk.SyncDir(filepath.Dir(path))
	}
	if err := b.Rekey(); err != nil {
		t.Fatalf("Rekey: %v", err)
	}
	if b.KeyChangePending() || !slices.Equal(keysOn(d.Disk), []string{"key-2"}) {
		t.Fatalf("pending %v, keys %v", b.KeyChangePending(), keysOn(d.Disk))
	}
}

// TestSegmentNameNotFlushedKeepsTheOldKey: a rewritten segment whose name does
// not reach the disk stops the change before the old key goes.
func TestSegmentNameNotFlushedKeepsTheOldKey(t *testing.T) {
	b, d := openNameLoss(t)
	if err := b.Enqueue(ctx, numbered(0, 3)); err != nil {
		t.Fatal(err)
	}
	d.syncName = func(path string) error {
		if filepath.Base(path) == segmentName(1) {
			return fmt.Errorf("%w: in use", fsutil.ErrNotFlushed)
		}
		return d.Disk.SyncDir(filepath.Dir(path))
	}
	if err := b.Rekey(); !errors.Is(err, ErrNoRoom) {
		t.Fatalf("Rekey: %v", err)
	}
	if !b.KeyChangePending() {
		t.Fatal("the key change is not pending")
	}
	if k := keysOn(d.Disk); !slices.Equal(k, []string{"key-1", "key-2"}) {
		t.Fatalf("keys %v", k)
	}
	// Nothing is lost: the old key still opens everything.
	c := &core{}
	if err := drain(b, c); err != nil || !slices.Equal(c.got, []int{0, 1, 2}) {
		t.Fatalf("%v, delivered %v", err, c.got)
	}
}

// TestPositionNameNotFlushedKeepsTheOldKey: a position whose new name does not
// reach the disk keeps the old key.
func TestPositionNameNotFlushedKeepsTheOldKey(t *testing.T) {
	b, d := openNameLoss(t)
	if err := b.Enqueue(ctx, numbered(0, 3)); err != nil {
		t.Fatal(err)
	}
	d.syncName = func(path string) error {
		if filepath.Base(path) == positionName {
			return fmt.Errorf("%w: in use", fsutil.ErrNotFlushed)
		}
		return d.Disk.SyncDir(filepath.Dir(path))
	}
	if err := b.Rekey(); !errors.Is(err, ErrNoRoom) {
		t.Fatalf("Rekey: %v", err)
	}
	if !b.KeyChangePending() || !slices.Equal(keysOn(d.Disk), []string{"key-1", "key-2"}) {
		t.Fatalf("pending %v, keys %v", b.KeyChangePending(), keysOn(d.Disk))
	}
}

// reopenNameLoss opens the same disk again, with names that can be lost.
func reopenNameLoss(t *testing.T, d *nameLossDisk) *Buffer {
	t.Helper()
	o := ownKeys(d.Disk, newClock(), &bytes.Buffer{})
	o.fs = d
	b, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestRestartFinishesAPendingKeyChange: a key change that waited because the new
// key's name would not reach the disk is finished by the next start once the
// name can be written out, and nothing is lost.
func TestRestartFinishesAPendingKeyChange(t *testing.T) {
	d := &nameLossDisk{Disk: powerloss.New()}
	b := reopenNameLoss(t, d)
	if err := b.Enqueue(ctx, numbered(0, 4)); err != nil {
		t.Fatal(err)
	}
	d.refuse()
	if err := b.Rekey(); !errors.Is(err, ErrNoRoom) {
		t.Fatalf("Rekey: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	d.syncName = nil
	b = reopenNameLoss(t, d)
	if b.KeyChangePending() {
		t.Fatal("the key change is still pending")
	}
	if k := keysOn(d.Disk); !slices.Equal(k, []string{"key-2"}) {
		t.Fatalf("keys %v", k)
	}
	if err := complete(d.Disk, newClock(), 4); err != nil {
		t.Fatal(err)
	}
}

// TestRestartSetsAsideAnUnflushableKey: when the name of the new key still will
// not reach the disk at the next start, the previous key stays and the new one
// is put aside; no data is left under a key that is not there.
func TestRestartSetsAsideAnUnflushableKey(t *testing.T) {
	d := &nameLossDisk{Disk: powerloss.New()}
	b := reopenNameLoss(t, d)
	if err := b.Enqueue(ctx, numbered(0, 4)); err != nil {
		t.Fatal(err)
	}
	d.refuse()
	if err := b.Rekey(); !errors.Is(err, ErrNoRoom) {
		t.Fatalf("Rekey: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	// The name still will not reach the disk: the new key is put aside.
	b = reopenNameLoss(t, d)
	if b.KeyChangePending() {
		t.Fatal("the key change should have been given up")
	}
	if k := keysOn(d.Disk); !slices.Equal(k, []string{"key-1"}) {
		t.Fatalf("keys %v", k)
	}
	c := &core{}
	if err := drain(b, c); err != nil || !slices.Equal(c.got, []int{0, 1, 2, 3}) {
		t.Fatalf("%v, delivered %v", err, c.got)
	}
}
