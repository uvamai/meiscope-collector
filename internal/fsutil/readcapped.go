package fsutil

import "errors"

var (
	// ErrTooLarge means a file is larger than its reader allows.
	ErrTooLarge = errors.New("the file is larger than allowed")
	// ErrNotRegular means the name is a link, a directory or a device, not a
	// plain file. Such a file is never followed or read.
	ErrNotRegular = errors.New("not a plain file")
)

// ErrDirNotPrivate means a state directory could be changed by somebody other
// than the collector's user or root.
var ErrDirNotPrivate = errors.New("the state directory can be changed by other users")
