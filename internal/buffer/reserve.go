package buffer

import (
	"errors"
	"io/fs"
	"path/filepath"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
)

// diskLowLimit is the free space below which Enqueue refuses new data: the
// smaller of minFreeBytes and freeFraction of the disk, never below
// minFreeFloor.
func diskLowLimit(total uint64) uint64 {
	return max(minFreeFloor, min(minFreeBytes, total*freeFraction/100))
}

// freeSpace returns the free and total bytes of the file system that holds the
// buffer directory.
func (b *Buffer) freeSpace() (free, total uint64, ok bool) {
	return b.opts.FreeSpace(b.opts.Dir)
}

// diskLow reports whether the disk has too little free space to take new data.
// It is called with b.mu held.
func (b *Buffer) diskLow() bool {
	free, total, ok := b.freeSpace()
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
// space.
func (b *Buffer) DiskLow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.diskLow()
}

// reservePath is the path of the buffer's reserve file.
func (b *Buffer) reservePath() string {
	return filepath.Join(b.opts.Dir, reserveName)
}

// ensureReserve writes the reserve file after a start and after it was used,
// when it is missing or has the wrong size. A failure never stops the buffer:
// it is logged once and tried again at the next ack or Enqueue.
func (b *Buffer) ensureReserve() {
	if !b.reserveMissing {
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
	if present, err := fsutil.ReservePresent(b.fs, b.reservePath()); err != nil || present {
		return err
	}
	return fsutil.WriteReserve(b.fs, b.reservePath())
}

// writePosition writes the position file at path. On a full disk it frees the
// reserve and tries once more, so that delivered data can still be deleted. The
// reserve is written again by ensureReserve, after the delivered segments are
// gone.
func (b *Buffer) writePosition(path string, data []byte) error {
	err := fsutil.Replace(b.fs, path, data)
	if err == nil || !fsutil.IsDiskFull(err) {
		return err
	}
	b.reserveMissing = true
	if rerr := fsutil.RemoveReserve(b.fs, b.reservePath()); rerr != nil {
		b.opts.Log.Warn("buffer: could not remove the reserve to free space", "error", rerr)
	}
	return fsutil.Replace(b.fs, path, data)
}

// roomFor reports ErrNoRoom when writing n more bytes would leave less than
// rewriteFree free.
func (b *Buffer) roomFor(n int64) error {
	free, _, ok := b.freeSpace()
	if !ok {
		return nil
	}
	if free < uint64(max(n, 0))+rewriteFree {
		return ErrNoRoom
	}
	return nil
}
