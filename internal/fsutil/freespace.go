package fsutil

import (
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// FreeSpace returns the free and total bytes of the file system that holds
// dir, as an unprivileged user sees them, and whether that is known.
func FreeSpace(dir string) (free, total uint64, ok bool) {
	return freeSpace(dir)
}

// IsDiskFull reports whether err means the file system has no space left.
func IsDiskFull(err error) bool { return isDiskFull(err) }

// ReserveSize is the size of a reserve file: a fixed amount of space that a
// critical write can free on a nearly full disk.
const ReserveSize = 1 << 20

// WriteReserve writes a reserve file of ReserveSize random bytes at path,
// mode 0600, durably.
func WriteReserve(fsys FS, path string) error {
	b := make([]byte, ReserveSize)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	return Replace(fsys, path, b)
}

// RemoveReserve removes the reserve file at path, freeing ReserveSize bytes.
// A missing file is not an error.
func RemoveReserve(fsys FS, path string) error {
	if err := fsys.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return fsys.SyncDir(filepath.Dir(path))
}

// ReservePresent reports whether the reserve file at path exists and has the
// right size. An error other than a missing file is returned, so that a file
// that cannot be read is not changed.
func ReservePresent(fsys FS, path string) (bool, error) {
	f, err := fsys.OpenFile(path, os.O_RDONLY, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return false, err
	}
	return st.Size() == ReserveSize, nil
}
