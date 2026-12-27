//go:build !windows

package fsutil

import (
	"os"
	"path/filepath"
)

// WhileInUse is for Windows, where a file that somebody has open cannot always
// be opened, replaced or removed.
func WhileInUse(do func() error) error { return do() }

// ReadFile is os.ReadFile for a file that another process may replace
// meanwhile.
func ReadFile(path string) ([]byte, error) { return os.ReadFile(filepath.Clean(path)) }
