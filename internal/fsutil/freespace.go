package fsutil

import (
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// FreeSpace returns the free and total bytes of the file system that holds
// dir, as an unprivileged user sees them, and whether that is known.
func FreeSpace(dir string) (free, total uint64, ok bool) {
	free, total, ok = freeSpace(dir)
	return free, total, ok && total > 0 // some file systems report no sizes
}

// IsDiskFull reports whether err means that the file system, or the share of it
// that this user may take, has no space left.
func IsDiskFull(err error) bool { return isDiskFull(err) }

// ReserveSize is the size of a reserve file, which keeps room for files that
// have to be written on a full disk: it is deleted directly before.
const ReserveSize = 1 << 20

// reserveSizes are the sizes that a reserve can have; the largest that fits is
// written. The last one is the least that is of use: the six small files of an
// identity can take a block each, and blocks have up to 64 KiB. The steps
// before it are of one such block. A reserve on a full disk has to fit into the
// room of the one before it, and a new identity or the file system itself can
// need a little more than the old one did.
var reserveSizes = []int{ReserveSize, 512 << 10, 448 << 10, 384 << 10}

// WriteReserve writes a reserve file with random content at path, mode 0600,
// durably; a smaller one of reserveSizes when the disk has no room for it.
func WriteReserve(fsys FS, path string) error {
	b := make([]byte, ReserveSize)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	var err error
	for _, size := range reserveSizes {
		err = Replace(fsys, path, b[:size])
		if !IsDiskFull(err) || errors.Is(err, ErrNotSynced) {
			break
		}
	}
	return err
}

// RemoveReserve removes the reserve file at path. A missing file is not an
// error.
func RemoveReserve(fsys FS, path string) error {
	if err := fsys.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return fsys.SyncDir(filepath.Dir(path))
}

// ReservePresent reports whether the reserve file at path exists and has one of
// reserveSizes. An error other than a missing file is returned, so that a file that
// cannot be read is not changed.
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
	return slices.Contains(reserveSizes, int(st.Size())), nil
}

// RemoveTemps removes what a crash during a Replace of path left behind.
func RemoveTemps(fsys FS, path string) error {
	files, err := fsys.ReadDir(filepath.Dir(path))
	if err != nil {
		return err
	}
	var errs []error
	for _, f := range files {
		if strings.HasPrefix(f.Name(), "."+filepath.Base(path)+"-") && f.Type().IsRegular() {
			errs = append(errs, fsys.Remove(filepath.Join(filepath.Dir(path), f.Name())))
		}
	}
	return errors.Join(errs...)
}
