// Package fsutil holds small durable-file helpers.
package fsutil

import (
	"fmt"
	"os"
	"path/filepath"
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
