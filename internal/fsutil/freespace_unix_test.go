//go:build linux || darwin

package fsutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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

func TestIsDiskFull(t *testing.T) {
	for err, want := range map[error]bool{syscall.ENOSPC: true, syscall.EDQUOT: true, syscall.EIO: false, syscall.EROFS: false} {
		if got := IsDiskFull(fmt.Errorf("write: %w", &os.PathError{Err: err})); got != want {
			t.Errorf("%v: %t", err, got)
		}
	}
	if IsDiskFull(nil) {
		t.Error("nil")
	}
}

// small is a disk with room for files of up to max bytes.
type small struct {
	OS
	max int
	err error
}

type smallFile struct {
	File
	s small
}

func (s small) CreateTemp(dir, pattern string) (File, string, error) {
	f, name, err := s.OS.CreateTemp(dir, pattern)
	return smallFile{f, s}, name, err
}

func (f smallFile) WriteAt(b []byte, off int64) (int, error) {
	if len(b) > f.s.max {
		return 0, f.s.err
	}
	return f.File.WriteAt(b, off)
}

// TestHalfAReserve: on a disk without room for a whole reserve, half of one is
// written; nothing smaller, and not for another error.
func TestHalfAReserve(t *testing.T) {
	for _, c := range []struct {
		max  int
		err  error
		want int64
	}{
		{ReserveSize, syscall.ENOSPC, ReserveSize},
		{ReserveSize - 1, syscall.ENOSPC, ReserveSize / 2},
		{ReserveSize / 2, syscall.EDQUOT, ReserveSize / 2},
		{ReserveSize/2 - 1, syscall.ENOSPC, -1},
		{ReserveSize - 1, syscall.EIO, -1},
	} {
		dir := t.TempDir()
		path := filepath.Join(dir, "reserve")
		err := WriteReserve(small{max: c.max, err: c.err}, path)
		size := int64(-1)
		if st, serr := os.Stat(path); serr == nil {
			size = st.Size()
		}
		if size != c.want || (err == nil) != (c.want > 0) || err != nil && !errors.Is(err, c.err) {
			t.Errorf("room for %d, %v: %d bytes, %v", c.max, c.err, size, err)
		}
		files, _ := os.ReadDir(dir)
		for _, f := range files {
			if strings.HasPrefix(f.Name(), ".") {
				t.Errorf("%s is left behind", f.Name())
			}
		}
	}
}
