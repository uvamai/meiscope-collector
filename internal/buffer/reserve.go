package buffer

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"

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

// makeReserve writes the reserve file, when the free space is known. A failure
// is not a reason to stop the buffer.
func (b *Buffer) makeReserve() {
	if _, _, ok := b.freeSpace(); !ok {
		return
	}
	if err := b.cleanReserveTemps(); err != nil {
		b.opts.Log.Warn("buffer: could not remove the temporary files of the reserve", "error", err)
	}
	if err := fsutil.WriteReserve(b.fs, b.reservePath()); err != nil {
		b.opts.Log.Warn("buffer: could not write the reserve file", "error", err)
	}
}

// cleanReserveTemps removes the temporary files a crash left while the reserve
// was written.
func (b *Buffer) cleanReserveTemps() error {
	files, err := b.fs.ReadDir(b.opts.Dir)
	if err != nil {
		return err
	}
	for _, e := range files {
		if !strings.HasPrefix(e.Name(), "."+reserveName+"-") {
			continue
		}
		if err := b.fs.Remove(filepath.Join(b.opts.Dir, e.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// writePosition writes the position file at path. On a full disk it frees the
// reserve and tries once more, so that delivered data can still be deleted.
func (b *Buffer) writePosition(path string, data []byte) error {
	err := fsutil.Replace(b.fs, path, data)
	if err == nil || !fsutil.IsDiskFull(err) {
		return err
	}
	if _, _, ok := b.freeSpace(); !ok {
		return err
	}
	if rerr := fsutil.RemoveReserve(b.fs, b.reservePath()); rerr != nil {
		b.opts.Log.Warn("buffer: could not remove the reserve to free space", "error", rerr)
	}
	if err = fsutil.Replace(b.fs, path, data); err != nil {
		return err
	}
	if rerr := fsutil.WriteReserve(b.fs, b.reservePath()); rerr != nil {
		b.opts.Log.Warn("buffer: could not write the reserve file again", "error", rerr)
	}
	return nil
}

// roomFor reports errNoRoom when writing n more bytes would leave less than
// rewriteFree free.
func (b *Buffer) roomFor(n int64) error {
	free, _, ok := b.freeSpace()
	if !ok {
		return nil
	}
	if free < uint64(n)+rewriteFree {
		return errNoRoom
	}
	return nil
}
