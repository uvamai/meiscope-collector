//go:build !windows

package fsutil

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// ReadFileCapped reads a plain file of at most limit bytes. A link in its
// place is not followed (the open fails), and anything but a plain file is
// refused, so a state file cannot be pointed somewhere else or made to read
// without end. Errors never hold any of the content.
func ReadFileCapped(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(filepath.Clean(path), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), ErrNotRegular)
	}
	return readCapped(f, path, limit)
}

func readCapped(r io.Reader, path string, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s: %w (%d KiB)", filepath.Base(path), ErrTooLarge, limit>>10)
	}
	return b, nil
}
