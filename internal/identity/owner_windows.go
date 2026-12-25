//go:build windows

package identity

import (
	"io/fs"
	"os"
)

// fileOwner is not used on Windows (checkPerm skips it).
func fileOwner(fs.FileInfo) (int, bool) { return 0, false }

// ownerOnly sets the opened directory to mode 0700 (the read-only bit is all
// Windows keeps of it).
func ownerOnly(root *os.Root) error { return root.Chmod(".", 0o700) }
