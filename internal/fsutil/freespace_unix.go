//go:build linux || darwin

package fsutil

import (
	"errors"
	"syscall"
)

// statfs is replaced in tests.
var statfs = syscall.Statfs

// freeSpace returns the free and total bytes of the file system that holds
// dir, as an unprivileged user sees them (syscall.Statfs).
func freeSpace(dir string) (free, total uint64, ok bool) {
	var st syscall.Statfs_t
	if err := statfs(dir, &st); err != nil {
		return 0, 0, false
	}
	return st.Bavail * uint64(st.Bsize), st.Blocks * uint64(st.Bsize), true //nolint:gosec // its type differs between the systems; never negative
}

func isDiskFull(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}
