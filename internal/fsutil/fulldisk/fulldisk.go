// Package fulldisk is for tests on small file systems that are really full.
package fulldisk

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"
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
	fill := func(f *os.File) (n int64) {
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
	// A file in many pieces can need a second block, for the list of the
	// pieces, before it takes one more. So what the filler cannot take goes
	// to a new file.
	var rest *os.File
	files := 0
	next := func() {
		g, err := os.OpenFile(filepath.Join(dir, "filler-"+strconv.Itoa(files)), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) //nolint:gosec // the test's own file
		if err != nil {
			return // no room for one: the last one stays
		}
		if rest != nil {
			_ = rest.Close()
		}
		rest = g
		files++
	}
	if next(); rest == nil {
		t.Fatal("no file for the rest")
	}
	t.Cleanup(func() { _ = rest.Close() })
	take = func() int64 {
		n := fill(f)
		k := fill(rest)
		if k > 0 {
			next()
		}
		return n + k
	}
	for range 3 { // a file system may give back some when it writes to the disk
		take()
		_ = f.Sync()
	}
	return take
}

// TakeFreed takes what got free after a file was cut or deleted, and waits for
// it: a file system gives the space back only when it has written the change to
// the disk. changed names what was changed: the file, or its directory.
func TakeFreed(t *testing.T, take func() int64, changed string) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		Sync(t, changed)
		if take() > 0 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("no block got free")
		}
	}
	Sync(t, changed)
}

// Sync writes the changes of a directory, or of a file, to the disk.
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
