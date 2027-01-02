package buffer

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// With Options.OwnKeys the buffer makes its keys itself and keeps each in a
// file key-<n> beside the streams: 32 random bytes, which only this user may
// read. The highest number is the current one. This protects a copied segment,
// not the directory: a copy or backup of it holds data and keys together. One
// process uses a directory; two that start in it at the same time can replace
// each other's key.
//
// A key is changed in four steps, and Open finishes what was interrupted:
//
//  1. The new key is written durably under the next number.
//  2. Each segment and position with another key is written again under a
//     temporary name
//  3. and renamed over the old one, so at any time it is the old or the new one.
//  4. When no segment uses them any more, the other keys are deleted.
//
// Steps 2 and 3 need free space for a copy of one segment at a time. Without it
// the change waits (KeyChangePending): the buffer works with both keys, new
// observations go under the new one, and FinishRekey, the next start or the
// delivery of the old segments ends the change. Data under a deleted key cannot
// be read any more, but deleting a file does not prove that an SSD or a snapshot
// has no copy of the key.
const (
	keyPrefix = "key-"
	maxKeyAge = 24 * time.Hour
	// keyNameFlushWait is how long the name of a new key file may take to reach
	// the disk before the change waits for it. On Windows a write-out can be
	// refused for a moment while somebody still has the file open.
	keyNameFlushWait = 3 * time.Second
)

// key is a data key; the one of Options.Key has the number 0.
type key struct {
	number uint32
	aead   cipher.AEAD
	made   time.Time
}

func newAEAD(raw []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(raw)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func keyName(number uint32) string { return keyPrefix + strconv.FormatUint(uint64(number), 10) }

func (b *Buffer) keyPath(number uint32) string {
	return filepath.Join(b.opts.Dir, keyName(number))
}

// readKeys reads the key files and changes nothing. A file of the wrong length
// is damaged. One that is not a private file of this user is an error: it may
// be the right key, and only the operator can say why it is like that.
func (b *Buffer) readKeys() (damaged []uint32, temps []string, _ error) {
	files, err := b.fs.ReadDir(b.opts.Dir)
	if err != nil {
		return nil, nil, err
	}
	for _, e := range files {
		path := filepath.Join(b.opts.Dir, e.Name())
		if strings.HasPrefix(e.Name(), "."+keyPrefix) {
			temps = append(temps, path)
			continue
		}
		n, err := strconv.ParseUint(strings.TrimPrefix(e.Name(), keyPrefix), 10, 32)
		number := uint32(n) //nolint:gosec // parsed with 32 bits
		if err != nil || number == 0 || e.Name() != keyName(number) {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			return nil, nil, err
		}
		if !fi.Mode().IsRegular() {
			return nil, nil, notPrivate(path, errors.New("it is not a regular file"))
		}
		raw, fi, err := b.readKey(path)
		if err != nil {
			return nil, nil, err
		}
		b.lastKey = max(b.lastKey, number)
		if fi.Size() != KeySize || bytes.Equal(raw, make([]byte, KeySize)) {
			clear(raw)
			damaged = append(damaged, number)
			continue
		}
		aead, err := newAEAD(raw)
		clear(raw) // the cipher has its own copy
		if err != nil {
			return nil, nil, err
		}
		b.keys[number] = key{number, aead, fi.ModTime()}
	}
	return damaged, temps, nil
}

// readKey reads up to KeySize bytes of a key file. Owner and rights are those of
// the open file, so what was checked is what is read.
func (b *Buffer) readKey(path string) ([]byte, fs.FileInfo, error) {
	f, err := openPrivate(b.fs, path)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()
	return startOf(f, KeySize)
}

func notPrivate(path string, why error) error {
	return fmt.Errorf("the key file %s is not used: %w. Only the user of the collector may have access to it (%s). Nothing was changed; correct it and start again", path, why, privateMeans)
}

// settleKeys sets the damaged keys aside, and those that open none of the
// segments that name them, because their file was replaced. The segments follow
// in load. Then it chooses the current key or makes one.
//
// What is set aside stays for 72 hours, but at most 64 MiB of it, the newest
// (setAside). Above that the key goes first; the segments cannot be opened
// without it anyway.
func (b *Buffer) settleKeys(all []found, damaged []uint32, temps []string) error {
	for _, t := range temps {
		if err := b.fs.Remove(t); err != nil {
			return err
		}
	}
	opened, failed := map[uint32]bool{}, map[uint32]bool{}
	for _, f := range all {
		for _, seg := range f.segs {
			switch {
			case errors.Is(seg.err, errWrongKey):
				failed[seg.key] = true
				b.named[seg.key] = true // a new key gets a number no segment names
			case !errors.Is(seg.err, fsutil.ErrDamaged):
				opened[seg.key] = true
			}
		}
		if f.position != nil {
			opened[f.positionKey] = true
		}
	}
	for _, n := range slices.Sorted(maps.Keys(b.keys)) {
		if failed[n] && !opened[n] {
			damaged = append(damaged, n)
			delete(b.keys, n)
		}
	}
	for _, n := range damaged {
		if err := b.setAside(b.keyPath(n), keyName(n)); err != nil {
			return err
		}
		b.opts.Log.Error("buffer: "+b.asideText()+" a key that is damaged or was replaced; what it encrypted is lost", "key", n)
	}
	if len(b.keys) == 0 {
		return b.newKey()
	}
	// The current key is the highest one, but a key that was made and could not
	// reach the disk cannot be the current one: data under it would lose its key
	// in a power loss. Only the highest can be such a key, so it is the one to
	// check; if its name cannot be made durable it is put aside and the previous
	// key stays.
	if b.namesCanBeLost() {
		n := slices.Max(slices.Collect(maps.Keys(b.keys)))
		if err := b.flushKeyName(b.keyPath(n)); err != nil {
			if !errors.Is(err, fsutil.ErrNotFlushed) {
				return err
			}
			if err := b.setAside(b.keyPath(n), keyName(n)); err != nil {
				return err
			}
			b.opts.Log.Error("buffer: "+b.asideText()+" a key whose name could not be made durable; what it encrypted is lost", "key", n)
			delete(b.keys, n)
			if len(b.keys) == 0 {
				return b.newKey()
			}
		}
	}
	b.key = b.keys[slices.Max(slices.Collect(maps.Keys(b.keys)))]
	return nil
}

// switchMode finds out whether something in the buffer is from before
// metadata-only mode. If so, it makes a new key, and rewrite then does the rest:
// every record in the clear is changed to the form of the mode, segment by
// segment, and the old key, which opens what the disk may keep of the old
// segments, is deleted at the end. After a crash the next Open goes on; no
// segment in the clear is under the current key then, and no other key is made.
func (b *Buffer) switchMode(all []found) error {
	underCurrent := false
	for _, f := range all {
		for _, seg := range f.segs {
			b.switching = b.switching || seg.clear
			underCurrent = underCurrent || seg.clear && seg.key == b.key.number
		}
		b.switching = b.switching || f.clearPosition
		underCurrent = underCurrent || f.clearPosition && f.positionKey == b.key.number
	}
	if !underCurrent {
		return nil
	}
	return noRoom(b.newKey())
}

func (b *Buffer) switchError(err error) error {
	return fmt.Errorf("what waits from before metadata-only mode could not be changed to its form, so nothing is sent or collected; the next start goes on: %w", err)
}

// everyStream returns all streams and the held part of each. What is done to
// the whole buffer is done to these.
func (b *Buffer) everyStream() []*Stream {
	var all []*Stream
	for _, name := range slices.Sorted(maps.Keys(b.streams)) {
		all = append(all, b.streams[name], b.streams[name].held)
	}
	return all
}

// newKey makes the next key and the current one, under the first number above
// the key files that no segment names.
//
// No key file is overwritten: the name must be free just before the new file
// gets it. Between that look and the rename another process could still take
// the name; only the rule of one process for a directory excludes that.
func (b *Buffer) newKey() error {
	number := b.lastKey
	for {
		if number == math.MaxUint32 {
			return errors.New("no key number is left")
		}
		if number++; !b.named[number] {
			break
		}
	}
	path := b.keyPath(number)
	// The listing says whether the name is free; opening it could wait for
	// ever on something that is not a file, with the lock held.
	if free, err := freeName(b.fs, b.opts.Dir, keyName(number)); err != nil {
		return err
	} else if free != keyName(number) {
		return fmt.Errorf("%s was not there at the start, so another process uses this directory. It was not changed; give each collector a buffer directory of its own", path)
	}
	raw := make([]byte, KeySize)
	defer clear(raw)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	aead, err := newAEAD(raw)
	if err != nil {
		return err
	}
	if err := fsutil.Replace(b.fs, path, raw); err != nil {
		if errors.Is(err, fsutil.ErrNotSynced) {
			_ = b.fs.Remove(path) // nothing uses it, and the next call needs the name
		}
		return err
	}
	// A key is judged as soon as it is made, not only when it is read again at
	// the next start: one that is not a private file of this user is removed
	// before anything is written under it.
	if err := b.judgeKey(path); err != nil {
		_ = b.fs.Remove(path)
		return err
	}
	made := key{number, aead, b.opts.Clock.Now()}
	b.lastKey = number
	b.keys[number] = made
	// The new key is of no use while its name can be lost: a power loss would
	// then take the key back after the old one is gone. Until its name is on
	// the disk, the previous key stays current and the change waits; rewrite
	// makes it current once the name is there.
	if b.namesCanBeLost() {
		if err := b.flushKeyName(path); err != nil {
			return namePending(err)
		}
	}
	b.key = made
	return nil
}

// namesCanBeLost reports whether a name that was written out can still be taken
// back by a power loss (Windows): then a name must be confirmed on the disk
// before data that needs it is relied on. On the other systems the directory
// sync of a write already made the name durable.
func (b *Buffer) namesCanBeLost() bool {
	_, ok := b.fs.(fsutil.NameSyncer)
	return ok
}

// judgeKey opens a key file the way readKeys does and says whether it is fit to
// use: a private file of this user only. What openPrivate refuses is a file
// another user can read or change.
func (b *Buffer) judgeKey(path string) error {
	f, err := openPrivate(b.fs, path)
	if err != nil {
		return err
	}
	return f.Close()
}

// flushKeyName makes the name of a new key file durable. A name that cannot be
// written out is tried again for keyNameFlushWait; only when it is still not on
// the disk after that is the error returned, so the caller keeps the previous
// key and tries later.
func (b *Buffer) flushKeyName(path string) error {
	deadline := b.opts.Clock.Now().Add(keyNameFlushWait)
	for {
		err := fsutil.SyncName(b.fs, path)
		if err == nil || !errors.Is(err, fsutil.ErrNotFlushed) {
			return err
		}
		if !b.opts.Clock.Now().Before(deadline) {
			return err
		}
		if err := b.opts.Clock.Sleep(context.Background(), time.Second); err != nil {
			return err
		}
	}
}

// namePending is the error of a name that could not be made durable during a
// key change: ErrNoRoom when it is worth another try (so the previous key stays
// and the change waits), the error itself otherwise.
func namePending(err error) error {
	if errors.Is(err, fsutil.ErrNotFlushed) {
		return fmt.Errorf("%w: %w", ErrNoRoom, err)
	}
	return err
}

// KeyChangeWaits says what to do when KeyChangePending is true, for a log or a
// status page.
const KeyChangeWaits = "the change of the buffer's key waits for free space; until it is finished the previous key stays on this host. Free space on the disk that holds the buffer; the change then goes on"

// Rekey encrypts everything in the buffer with a new key and deletes the old
// one. Only when it returns nil, nothing is left under a key that was there
// before the call. An earlier change that waits is finished first, so that a
// full disk does not collect keys.
//
// After ErrNoRoom the buffer works on. After any other error behind the first
// step nothing more can be sent or written: after Close, Open finishes the
// change.
func (b *Buffer) Rekey() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return errClosed
	}
	if !b.opts.OwnKeys {
		return errors.New("the buffer does not make its keys itself")
	}
	if err := b.finishRekey(); err != nil {
		return err
	}
	if err := b.newKey(); err != nil {
		return fmt.Errorf("buffer key: %w", noRoom(err))
	}
	return b.finishRekey()
}

// KeyChangePending reports whether a key change is not finished: the previous
// key is still on disk.
func (b *Buffer) KeyChangePending() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.keys) > 1
}

// FinishRekey goes on with a key change that waits, and does nothing when there
// is none. It makes no new key. Its errors are those of Rekey.
func (b *Buffer) FinishRekey() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return errClosed
	}
	return b.finishRekey()
}

func (b *Buffer) finishRekey() error {
	err := b.rewrite()
	if err == nil || errors.Is(err, ErrNoRoom) {
		return err
	}
	b.closed = true // what is on disk may be further than what is in memory
	return fmt.Errorf("buffer key change not finished, close the buffer and open it again: %w", err)
}

// dropIdleKeys ends a key change that waits when no segment has an old key any
// more, because then nothing has to be copied. A failure is no reason to stop.
func (b *Buffer) dropIdleKeys() {
	if !b.started || b.rewriting || len(b.keys) == 1 {
		return
	}
	for _, s := range b.everyStream() {
		for _, seg := range s.segs {
			if seg.key != b.key.number {
				return
			}
		}
	}
	if err := b.rewrite(); err != nil {
		b.opts.Log.Warn("buffer: could not delete the previous key", "error", err)
	}
}

// rewrite does steps 2 to 4 for everything that is not under the current key.
func (b *Buffer) rewrite() error {
	// A key that was made but not yet activated, because its name could not be
	// made durable, becomes the current key only once its name is on the disk:
	// until then data must not be written under it, or a power loss could leave
	// the data without its key.
	if b.namesCanBeLost() && len(b.keys) > 1 {
		highest := slices.Max(slices.Collect(maps.Keys(b.keys)))
		if highest != b.key.number {
			if err := b.flushKeyName(b.keyPath(highest)); err != nil {
				return namePending(err)
			}
			b.key = b.keys[highest]
		}
	}
	if len(b.keys) == 1 {
		return nil // every segment in use has one of the keys
	}
	b.rewriting = true
	defer func() { b.rewriting = false }()
	for _, s := range b.everyStream() {
		s.dropDelivered()
		for _, seg := range s.segs {
			if seg.key == b.key.number {
				continue
			}
			if seg.end <= s.acked+1 {
				return fmt.Errorf("%s: a delivered segment with an old key cannot be deleted", s.path(seg))
			}
			if err := s.rewriteSegment(seg); err != nil {
				return err
			}
			// The segment now holds the new key, but its name is not durable
			// yet. It must be on the disk before the old key goes, or a power
			// loss brings back the old form without its key.
			if b.namesCanBeLost() {
				if err := fsutil.SyncName(b.fs, s.path(seg)); err != nil {
					return namePending(err)
				}
			}
		}
		// A failed call may have left the file with the next number behind
		// (undo). It would be taken for a loss without its key.
		if err := b.fs.Remove(s.path(&segment{number: s.next})); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if s.positioned && s.positionKey != b.key.number {
			if err := s.ack(s.acked); err != nil {
				return noRoom(err)
			}
			// The position, like the segments, is under the new key now; its
			// name has to be durable before the old key goes.
			if b.namesCanBeLost() {
				if err := fsutil.SyncName(b.fs, filepath.Join(s.dir(), positionName)); err != nil {
					return namePending(err)
				}
			}
		}
		// A deleted segment must not come back after a power loss when its
		// key is gone.
		if err := b.fs.SyncDir(s.dir()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	for n := range b.keys {
		if n == b.key.number {
			continue
		}
		if err := b.fs.Remove(b.keyPath(n)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		delete(b.keys, n)
	}
	return b.fs.SyncDir(b.opts.Dir)
}

// rewriteSegment replaces seg by one with the same records under the current
// key, and in the form of the mode when seg is from before it. A damaged record
// keeps its place, as one without content. When a record that waits cannot be
// reached any more, because the file was damaged after the start, nothing is
// replaced: the file is what shows the damage, and the next Open counts and
// reports it.
func (s *Stream) rewriteSegment(seg *segment) error {
	out, next, err := s.newHeader(seg.number)
	if err != nil {
		return err
	}
	type place struct{ off, n int64 }
	places := map[uint64]place{}
	var sealErr error
	var taken privacy.Counts
	dropped := map[uint64]bool{}
	_, _, _, err = s.walk(seg, seg.end, func(seq uint64, _, _ int64, pt []byte) {
		off := int64(len(out)) + frameSize
		var err error
		if seg.clear && pt != nil {
			var one privacy.Counts
			pt, one, err = s.b.inForm(pt)
			if seq > s.acked {
				taken.Add(one)
			}
			dropped[seq] = len(one.Dropped) > 0
		}
		if err == nil {
			out, err = next.seal(out, seq, pt)
		}
		if err != nil {
			sealErr = err
		}
		places[seq] = place{off, int64(len(out)) - off}
	})
	if err = errors.Join(err, sealErr); err != nil {
		return err
	}
	for _, e := range s.pending {
		if _, ok := places[e.seq]; e.seg == seg && !ok {
			return fmt.Errorf("%s: %w: record %d cannot be reached any more; the file was not changed", s.path(seg), fsutil.ErrDamaged, e.seq)
		}
	}
	if err := s.b.roomFor(int64(len(out))); err != nil {
		return err
	}
	if err := fsutil.Replace(s.fs(), s.path(seg), out); err != nil {
		return noRoom(err)
	}
	*s.used() += int64(len(out)) - seg.size
	for i, e := range s.pending {
		if e.seg == seg {
			s.pending[i].off, s.pending[i].n = places[e.seq].off, places[e.seq].n
			if seg.clear {
				s.b.switched++
			}
		}
	}
	s.pending = slices.DeleteFunc(s.pending, func(e entry) bool { return e.seg == seg && dropped[e.seq] })
	s.b.switchCounts.Add(taken)
	seg.sealer, seg.key, seg.size, seg.clear = next, s.b.key.number, int64(len(out)), false
	return nil
}

// inForm returns the plain text of a record in the form of the mode, with the
// time it has.
func (b *Buffer) inForm(pt []byte) ([]byte, privacy.Counts, error) {
	var rec record
	if json.Unmarshal(pt, &rec) != nil {
		return nil, privacy.Counts{}, nil // as a damaged one
	}
	obs, counts, err := b.opts.Policy.Apply([]submit.Observation{rec.Obs})
	if err != nil {
		return nil, counts, err
	}
	if len(obs) == 1 {
		rec.Obs = obs[0]
		out, err := json.Marshal(rec)
		if err != nil || len(out) <= maxPlain {
			return out, counts, err
		}
		counts = privacy.Counts{Dropped: map[privacy.Reason]int{privacy.TooLarge: 1}} // the next start would take it for damage
	}
	rec.Obs, rec.Dropped = submit.Observation{}, true
	out, err := json.Marshal(rec)
	return out, counts, err
}

// renewIdleKey changes a key older than a day while there is nothing to write
// again; before all streams are loaded that is not known. A failure is no
// reason to stop: the old key still works.
func (b *Buffer) renewIdleKey() {
	if !b.started || b.rewriting || !b.opts.OwnKeys || b.opts.Clock.Now().Sub(b.key.made) < maxKeyAge {
		return
	}
	for _, s := range b.everyStream() {
		if len(s.segs) > 0 {
			return
		}
	}
	err := b.newKey()
	if err == nil {
		err = b.rewrite()
	}
	if err != nil {
		b.opts.Log.Warn("buffer: could not replace the key", "error", err)
	}
}
