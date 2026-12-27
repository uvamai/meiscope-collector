package buffer

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
)

// Free space below which the buffer refuses new data (Enqueue): 5 percent of
// the disk, but at least 128 MiB and at most 512 MiB. On a volume below 512 MiB
// it is a quarter of the volume, or a small one would never take anything.
// After the copy of a segment (key change) 64 MiB stay free, on a small volume a
// sixteenth of it.
const (
	minFree, maxFree = 128 << 20, 512 << 20
	freePercent      = 5
	smallVolume      = 4 // at most this part of a volume is kept free
	freeAfterCopy    = 64 << 20
	smallAfterCopy   = 16
)

// diskLowLimit is the free space that Enqueue needs on a disk of total bytes.
func diskLowLimit(total uint64) uint64 {
	return min(max(minFree, min(maxFree, total/100*freePercent)), total/smallVolume)
}

// diskLow is DiskLow for a caller that holds b.mu.
func (b *Buffer) diskLow() bool {
	free, total, ok := b.opts.FreeSpace(b.opts.Dir)
	if !ok {
		if !b.freeUnknown {
			b.freeUnknown = true
			b.opts.Log.Warn("buffer: the free space of the disk is not known; the buffer takes data without checking it")
		}
		return false
	}
	return free < diskLowLimit(total)
}

// DiskLow reports whether the disk that holds the buffer has too little free
// space for new data. What waits is still sent.
func (b *Buffer) DiskLow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.diskLow()
}

// roomFor returns ErrNoRoom when a copy of n bytes would leave too little free.
func (b *Buffer) roomFor(n int64) error {
	free, total, ok := b.opts.FreeSpace(b.opts.Dir)
	if ok && free < uint64(max(n, 0))+min(freeAfterCopy, total/smallAfterCopy) {
		return ErrNoRoom
	}
	return nil
}

// noRoom makes ErrNoRoom of a disk that got full while a file was written, if
// the old file is still in its place.
func noRoom(err error) error {
	if fsutil.IsDiskFull(err) && !errors.Is(err, fsutil.ErrNotSynced) && !errors.Is(err, ErrNoRoom) {
		return fmt.Errorf("%w: %w", ErrNoRoom, err)
	}
	return err
}

// The reserve is a file as large as a position. On a full disk the next
// position is written into it, where it needs no new space, and gets its name;
// the old position becomes the next reserve. So delivered data can be deleted
// also while another program takes every byte that gets free.
func (b *Buffer) reservePath() string { return filepath.Join(b.opts.Dir, reserveName) }

// writePosition replaces the position file at path.
func (b *Buffer) writePosition(path string, data []byte) error {
	err := fsutil.Replace(b.fs, path, data)
	if err == nil || !fsutil.IsDiskFull(err) || errors.Is(err, fsutil.ErrNotSynced) {
		return err
	}
	if rerr := b.useReserve(path, data); rerr != nil {
		return fmt.Errorf("%w; with the reserve: %w", err, rerr)
	}
	return nil
}

func (b *Buffer) useReserve(path string, data []byte) error {
	disk, ok := b.fs.(fsutil.LinkFS)
	if !ok || b.reserveMissing {
		return errors.New("no reserve")
	}
	if err := b.overwriteReserve(data); err != nil {
		return err
	}
	// load removes this name when a crash leaves it.
	old := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+"-old")
	if err := disk.Remove(old); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	lerr := disk.Link(path, old)
	if lerr != nil && !errors.Is(lerr, fs.ErrNotExist) {
		return lerr
	}
	if err := disk.Rename(b.reservePath(), path); err != nil {
		_ = disk.Remove(old)
		return err
	}
	b.reserveMissing = true
	// Both names are durable before the old file is written to.
	if err := errors.Join(disk.SyncDir(filepath.Dir(path)), disk.SyncDir(b.opts.Dir)); err != nil {
		return err
	}
	if lerr != nil {
		return nil // there was no position; ensureReserve makes the next reserve
	}
	if err := disk.Rename(old, b.reservePath()); err != nil {
		_ = disk.Remove(old)
		return nil //nolint:nilerr // the position is written
	}
	b.reserveMissing = false
	// It may have been under a key that is about to go. After a crash just here
	// it stays until the reserve is used again.
	if err := b.overwriteReserve(randomReserve()); err != nil {
		b.opts.Log.Warn("buffer: could not clear the reserve", "error", err)
	}
	_ = disk.SyncDir(b.opts.Dir)
	return nil
}

func (b *Buffer) overwriteReserve(data []byte) error {
	f, err := b.fs.OpenFile(b.reservePath(), os.O_RDWR, 0)
	if errors.Is(err, fs.ErrNotExist) {
		b.reserveMissing = true // somebody deleted it; ensureReserve writes it again
	}
	if err != nil {
		return err
	}
	_, err = f.WriteAt(data, 0)
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

func randomReserve() []byte {
	b := make([]byte, headerSize)
	_, _ = rand.Read(b) // never fails
	return b
}

// ensureReserve writes the reserve when it is missing. A failure never stops
// the buffer: it is logged once and tried again at the next ack or Enqueue.
func (b *Buffer) ensureReserve() {
	if !b.reserveMissing && len(b.reserveTemps) == 0 {
		return
	}
	err := b.writeReserve()
	if err == nil {
		b.reserveMissing, b.reserveLogged = false, false
		return
	}
	if !b.reserveLogged {
		b.reserveLogged = true
		b.opts.Log.Warn("buffer: the reserve file is missing and could not be written", "error", err)
	}
}

func (b *Buffer) writeReserve() error {
	for len(b.reserveTemps) > 0 {
		if err := b.fs.Remove(b.reserveTemps[0]); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		b.reserveTemps = b.reserveTemps[1:]
	}
	if !b.reserveMissing {
		return nil
	}
	return fsutil.Replace(b.fs, b.reservePath(), randomReserve())
}

// lookForReserve sets reserveMissing at the start. A file that is a position at
// the same time, after a crash, is no reserve: to write to it would change the
// position.
func (b *Buffer) lookForReserve(reserve fs.FileInfo, positions []fs.FileInfo) {
	disk, ok := b.fs.(interface{ SameFile(a, b fs.FileInfo) bool })
	b.reserveMissing = reserve == nil || reserve.Size() != headerSize ||
		ok && slices.ContainsFunc(positions, func(p fs.FileInfo) bool { return disk.SameFile(p, reserve) })
}
