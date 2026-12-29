//go:build !windows

package egress

import (
	"os"
	"path/filepath"
)

func readBundle(path string) ([]byte, error) { return os.ReadFile(filepath.Clean(path)) }
