package fsutil

import (
	"fmt"
	"os"
	"path/filepath"
)

// ReadFileCapped reads a plain file of at most limit bytes. A link or other
// reparse point in its place is refused, not followed, and so is anything but
// a plain file. Errors never hold any of the content.
func ReadFileCapped(path string, limit int64) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), ErrNotRegular)
	}
	if st.Size() > limit {
		return nil, fmt.Errorf("%s: %w (%d KiB)", filepath.Base(path), ErrTooLarge, limit>>10)
	}
	b, err := ReadFile(path)
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s: %w (%d KiB)", filepath.Base(path), ErrTooLarge, limit>>10)
	}
	return b, nil
}
