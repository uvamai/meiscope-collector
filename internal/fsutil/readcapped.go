package fsutil

import "errors"

var (
	// ErrTooLarge means a file is larger than its reader allows.
	ErrTooLarge = errors.New("the file is larger than allowed")
	// ErrNotRegular means the name is a link, a directory or a device, not a
	// plain file. Such a file is never followed or read.
	ErrNotRegular = errors.New("not a plain file")
)
