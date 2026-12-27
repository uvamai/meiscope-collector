//go:build linux || darwin

package fsutil

import (
	"syscall"
	"testing"
)

// TestFreeSpaceOfTheUser: the space that only root may use does not count, and
// a file system without sizes is one whose free space is not known.
func TestFreeSpaceOfTheUser(t *testing.T) {
	system := statfs
	t.Cleanup(func() { statfs = system })
	st := syscall.Statfs_t{Bsize: 4096, Blocks: 100, Bfree: 50, Bavail: 40}
	var fails error
	statfs = func(_ string, to *syscall.Statfs_t) error { *to = st; return fails }
	if free, total, ok := FreeSpace("/"); free != 40*4096 || total != 100*4096 || !ok {
		t.Errorf("%d of %d, %t", free, total, ok)
	}
	st = syscall.Statfs_t{Bsize: 4096}
	if _, _, ok := FreeSpace("/"); ok {
		t.Error("no sizes, but known")
	}
	if fails = syscall.EACCES; true {
		if _, _, ok := FreeSpace("/"); ok {
			t.Error("an error, but known")
		}
	}
}
