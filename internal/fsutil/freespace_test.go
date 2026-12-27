package fsutil

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func TestFreeSpace(t *testing.T) {
	free, total, ok := FreeSpace(t.TempDir())
	if !ok || total == 0 {
		t.Fatalf("free %d, total %d, ok %t", free, total, ok)
	}
}

func TestReserveFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "reserve")
	if err := WriteReserve(OS{}, path); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Size() != ReserveSize {
		t.Fatalf("%v, %d bytes", err, fi.Size())
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if err := RemoveReserve(OS{}, path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the reserve is still there: %v", err)
	}
	if err := RemoveReserve(OS{}, path); err != nil {
		t.Fatalf("removing a missing reserve: %v", err)
	}
}

// TestReserveSizes: only a file of one of the sizes is a reserve, anything else
// is written again.
func TestReserveSizes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reserve")
	for size, want := range map[int]bool{
		0: false, 320 << 10: false, 384<<10 - 1: false, 384 << 10: true, 448 << 10: true, 512<<10 - 1: false, 512 << 10: true,
		ReserveSize - 1: false, ReserveSize: true, ReserveSize + 1: false,
	} {
		if err := os.WriteFile(path, make([]byte, size), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := ReservePresent(OS{}, path); err != nil || got != want {
			t.Errorf("%d bytes: %t, %v", size, got, err)
		}
	}
}

// TestRemoveTemps: only what a crash left of this file goes.
func TestRemoveTemps(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"reserve", ".reserve-1", ".reserve-22", ".other-1", "reserve-1"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := RemoveTemps(OS{}, filepath.Join(dir, "reserve")); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range files {
		names = append(names, f.Name())
	}
	if want := []string{".other-1", "reserve", "reserve-1"}; !slices.Equal(names, want) {
		t.Errorf("%v, want %v", names, want)
	}
	if err := RemoveTemps(OS{}, filepath.Join(dir, "missing", "reserve")); err == nil {
		t.Error("no error for a directory that is not there")
	}
}

// full returns the two errors of the system for a disk without room, and
// another one.
func full() (a, b, other syscall.Errno) {
	if runtime.GOOS == "windows" {
		return 112, 39, 5 // ERROR_DISK_FULL, ERROR_HANDLE_DISK_FULL, ERROR_ACCESS_DENIED
	}
	return syscall.ENOSPC, syscall.EDQUOT, syscall.EIO
}

func TestIsDiskFull(t *testing.T) {
	a, b, other := full()
	for err, want := range map[error]bool{a: true, b: true, other: false, fs.ErrPermission: false} {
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

// TestSmallerReserve: on a disk without room for a whole reserve the largest
// size that fits is written; nothing below the last, and none after another
// error.
func TestSmallerReserve(t *testing.T) {
	a, b, other := full()
	for _, c := range []struct {
		max  int
		err  error
		want int64
	}{
		{ReserveSize, a, ReserveSize},
		{ReserveSize - 1, a, 512 << 10},
		{512 << 10, b, 512 << 10},
		{512<<10 - 1, a, 448 << 10},
		{448<<10 - 1, b, 384 << 10},
		{384 << 10, a, 384 << 10},
		{384<<10 - 1, a, -1},
		{ReserveSize - 1, other, -1},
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
