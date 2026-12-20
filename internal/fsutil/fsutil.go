// Package fsutil holds small durable-file helpers.
package fsutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// Seams for the tests, which inject failures that cannot be provoked portably.
var (
	createTemp = os.CreateTemp
	syncFile   = func(f *os.File) error { return f.Sync() }
	syncDir    = fsyncDir
)

// WriteFileAtomic writes b to path durably: a temporary file in the same
// directory is written, synced and renamed over path, so a crash leaves
// either the old or the new content, never a torn file. The directory is
// then fsynced too (FS-15): without that, a crash right after a successful
// rename can still roll the directory entry back to the old inode on next
// mount on some POSIX filesystems, silently reverting path to its previous
// content despite the write having "succeeded".
func WriteFileAtomic(path string, b []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	tmp, err := createTemp(dir, "."+filepath.Base(path)+"-*")
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	_, werr := tmp.Write(b)
	serr := syncFile(tmp)
	cerr := tmp.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("sync %s: %w", dir, err)
	}
	return nil
}

// fsyncDir fsyncs dir's own directory entry. Windows does not need this,
// and does not support fsyncing a directory handle the way POSIX does, so
// it does nothing there.
func fsyncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir) // #nosec G304 -- dir is the caller's own state directory
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
