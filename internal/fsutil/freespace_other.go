//go:build !linux && !darwin && !windows

package fsutil

// freeSpace: on this system the free space of a file system is not known.
func freeSpace(string) (free, total uint64, ok bool) {
	return 0, 0, false
}

func isDiskFull(error) bool { return false }
