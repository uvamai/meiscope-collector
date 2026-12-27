// Package fulldisk is for tests on small file systems that are really full.
package fulldisk

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// Env names the mount points, separated as in PATH. The tests fill them.
const Env = "TEST_FULL_DISKS"

// Dirs returns the mount points, or skips the test.
func Dirs(t *testing.T) []string {
	t.Helper()
	dirs := filepath.SplitList(os.Getenv(Env))
	if len(dirs) == 0 {
		t.Skip(Env + " is not set")
	}
	return dirs
}

// Temp makes a directory below mount for the time of the test.
func Temp(t *testing.T, mount string) string {
	t.Helper()
	dir, err := os.MkdirTemp(mount, "test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// Fill fills the file system that holds dir and returns what takes the bytes
// that got free since, and says how many.
func Fill(t *testing.T, dir string) (take func() int64) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(dir, "filler"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) //nolint:gosec // the test's own file
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	take = func() (n int64) {
		for size := 1 << 20; size >= 512; size /= 2 {
			for b := make([]byte, size); ; {
				k, err := f.Write(b)
				n += int64(k)
				if err != nil {
					break
				}
			}
		}
		return n
	}
	for range 3 { // a file system may give back some when it writes to the disk
		take()
		_ = f.Sync()
	}
	return take
}

// Sync lets the file system of dir give back the space of files that were cut
// or deleted.
func Sync(t *testing.T, dir string) {
	t.Helper()
	d, err := os.Open(dir) //nolint:gosec // the test's own directory
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(d.Sync(), d.Close()); err != nil {
		t.Fatal(err)
	}
}

// TakeAll is Fill, and until the end of the test another goroutine takes every
// byte that gets free. The function it returns says how many bytes that were.
func TakeAll(t *testing.T, dir string) func() int64 {
	t.Helper()
	take := Fill(t, dir)
	var mu sync.Mutex
	var later int64
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
				n := take()
				mu.Lock()
				later += n
				mu.Unlock()
			}
		}
	}()
	t.Cleanup(func() { close(stop); <-stopped })
	return func() int64 { mu.Lock(); defer mu.Unlock(); return later }
}
