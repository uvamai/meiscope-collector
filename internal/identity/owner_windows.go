//go:build windows

package identity

import (
	"io/fs"
	"os"
)

// fileOwner is not used on Windows (checkPerm skips it).
func fileOwner(fs.FileInfo) (int, bool) { return 0, false }

// owner is empty on Windows (no POSIX owners).
type owner struct{}

// handOverTo hands nothing over on Windows.
func handOverTo(*os.Root) (*owner, error) { return nil, nil }

// take does nothing on Windows.
func (*owner) take(*os.File) error { return nil }

// ownerOnly sets the opened directory to mode 0700 (the read-only bit is all
// Windows keeps of it).
func ownerOnly(root *os.Root) error { return root.Chmod(".", 0o700) }
