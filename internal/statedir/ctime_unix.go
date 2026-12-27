//go:build !windows && !darwin

package statedir

import (
	"io/fs"
	"syscall"
	"time"
)

// changed returns when the file or the number of its names changed last. Tests
// replace it.
var changed = func(st fs.FileInfo) time.Time {
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return time.Time{}
	}
	return time.Unix(s.Ctim.Unix())
}
