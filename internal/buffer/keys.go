package buffer

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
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
)

// With Options.OwnKeys the buffer makes its keys itself and keeps each in a
// file key-<n> beside the streams: 32 random bytes, mode 0600. The highest
// number is the current one. This protects a copied segment, not the directory:
// a copy or backup of it holds data and keys together.
//
// A key is changed in four steps, and Open finishes what was interrupted:
//
//  1. The new key is written durably under the next number.
//  2. Each segment and position with another key is written again under a
//     temporary name
//  3. and renamed over the old one, so at any time it is the old or the new one.
//  4. When no segment uses them any more, the other keys are deleted.
//
// Nothing can be sent before the last step. Data under a deleted key cannot be
// read any more, but deleting a file does not prove that an SSD or a snapshot
// has no copy of the key.
const (
	keyPrefix = "key-"
	maxKeyAge = 24 * time.Hour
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
		if !fi.Mode().IsRegular() || !privateFile(fi) {
			return nil, nil, fmt.Errorf("%s must be a regular file with one link and mode 0600 that belongs to the user of the collector; nothing was changed, correct it and start again", path)
		}
		raw, size, err := b.readStart(path, KeySize)
		if err != nil {
			return nil, nil, err
		}
		b.lastKey = max(b.lastKey, number)
		if size != KeySize || bytes.Equal(raw, make([]byte, KeySize)) {
			damaged = append(damaged, number)
			continue
		}
		aead, err := newAEAD(raw)
		if err != nil {
			return nil, nil, err
		}
		b.keys[number] = key{number, aead, fi.ModTime()}
	}
	return damaged, temps, nil
}

// settleKeys sets the damaged keys aside, and those that open none of the
// segments that name them, because their file was replaced. The segments follow
// in load. Then it chooses the current key or makes one.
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
				b.lastKey = max(b.lastKey, seg.key) // a new key gets a number no segment names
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
		b.opts.Log.Error("buffer: set a key aside that is damaged or was replaced; what it encrypted is lost", "key", n)
	}
	if len(b.keys) == 0 {
		return b.newKey()
	}
	b.key = b.keys[slices.Max(slices.Collect(maps.Keys(b.keys)))]
	return nil
}

// newKey makes the next key and the current one. No file is ever overwritten.
func (b *Buffer) newKey() error {
	if b.lastKey == math.MaxUint32 {
		return errors.New("no key number is left")
	}
	b.lastKey++
	raw := make([]byte, KeySize)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	aead, err := newAEAD(raw)
	if err != nil {
		return err
	}
	if err := fsutil.Replace(b.fs, b.keyPath(b.lastKey), raw); err != nil {
		return err
	}
	b.key = key{b.lastKey, aead, b.opts.Clock.Now()}
	b.keys[b.lastKey] = b.key
	return nil
}

// Rekey encrypts everything in the buffer with a new key and deletes the old
// one. When it fails after the new key was made, the buffer is closed: Open
// finishes the change, and until then nothing can be sent.
func (b *Buffer) Rekey() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return errClosed
	}
	if !b.opts.OwnKeys {
		return errors.New("the buffer does not make its keys itself")
	}
	if err := b.newKey(); err != nil {
		return fmt.Errorf("buffer key: %w", err)
	}
	if err := b.rewrite(); err != nil {
		b.closed = true // what is on disk may be further than what is in memory
		return fmt.Errorf("buffer key change not finished, open the buffer again: %w", err)
	}
	return nil
}

// rewrite does steps 2 to 4 for everything that is not under the current key.
func (b *Buffer) rewrite() error {
	if len(b.keys) == 1 {
		return nil // every segment in use has one of the keys
	}
	for _, name := range slices.Sorted(maps.Keys(b.streams)) {
		for _, s := range []*Stream{b.streams[name], b.streams[name].held} {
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
			}
			// A failed call may have left the file with the next number behind
			// (undo). It would be taken for a loss without its key.
			if err := b.fs.Remove(s.path(&segment{number: s.next})); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			if s.positioned && s.positionKey != b.key.number {
				if err := s.ack(s.acked); err != nil {
					return err
				}
			}
			// A deleted segment must not come back after a power loss when its
			// key is gone.
			if err := b.fs.SyncDir(s.dir()); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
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
// key. A damaged record keeps its place, as one without content.
func (s *Stream) rewriteSegment(seg *segment) error {
	out, next, err := s.newHeader(seg.number)
	if err != nil {
		return err
	}
	type place struct{ off, n int64 }
	places := map[uint64]place{}
	var sealErr error
	_, _, _, err = s.walk(seg, seg.end, func(seq uint64, _, _ int64, pt []byte) {
		off := int64(len(out)) + frameSize
		var err error
		if out, err = next.seal(out, seq, pt); err != nil {
			sealErr = err
		}
		places[seq] = place{off, int64(len(out)) - off}
	})
	if err = errors.Join(err, sealErr); err != nil {
		return err
	}
	if err := fsutil.Replace(s.fs(), s.path(seg), out); err != nil {
		return err
	}
	*s.used() += int64(len(out)) - seg.size
	seg.sealer, seg.key, seg.size = next, s.b.key.number, int64(len(out))
	for i, e := range s.pending {
		if e.seg == seg {
			s.pending[i].off, s.pending[i].n = places[e.seq].off, places[e.seq].n
		}
	}
	return nil
}

// renewIdleKey changes a key older than a day while there is nothing to write
// again; before all streams are loaded that is not known. A failure is no
// reason to stop: the old key still works.
func (b *Buffer) renewIdleKey() {
	if !b.started || !b.opts.OwnKeys || b.opts.Clock.Now().Sub(b.key.made) < maxKeyAge {
		return
	}
	for _, s := range b.streams {
		if len(s.segs)+len(s.held.segs) > 0 {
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
