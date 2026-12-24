// Package fsutil holds small durable-file helpers.
package fsutil

import (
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

// WriteFileAtomic is Replace on the real file system; it creates the directory
// when it is missing.
func WriteFileAtomic(path string, b []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	return Replace(OS{}, path, b)
}

// fsyncDir fsyncs dir's own directory entry. Windows does not support that the
// way POSIX does, so it does nothing there, and nothing forces a rename to disk:
// a power loss within seconds may take a new or replaced file back.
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
