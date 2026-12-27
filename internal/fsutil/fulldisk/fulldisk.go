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

	"github.com/uvamai/meiscope-collector/internal/fsutil"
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

// room returns how many bytes a program can still get on the file system that
// holds path. The system's own number is asked, because a write that fails
// does not say why.
//
// ext4 keeps a few hundred blocks for its own lists, and takes some of them for
// a moment when it writes a file in pieces to the disk. If one of them is still
// out when a file is deleted, the free block goes back there: no program can
// have it, and there is room for nothing.
func room(t *testing.T, path string) uint64 {
	t.Helper()
	free, _, ok := fsutil.FreeSpace(path)
	if !ok {
		t.Fatalf("the free space of %s is not known", path)
	}
	return free
}

// fullWithin is how long filling may take.
const fullWithin = 60 * time.Second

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
		// What was written goes to the disk at once: only then is it settled
		// how much of the disk it takes.
		n := fill(f)
		if n > 0 {
			_ = f.Sync()
		}
		k := fill(rest)
		if k > 0 {
			_ = rest.Sync()
			next()
		}
		return n + k
	}
	untilFull(t, take, dir)
	return take
}

// untilFull takes until nothing more can be taken and there is no room.
func untilFull(t *testing.T, take func() int64, path string) {
	t.Helper()
	for end := time.Now().Add(fullWithin); ; time.Sleep(time.Millisecond) {
		n, free := take(), room(t, path)
		if n == 0 && free == 0 {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("the disk does not get full: %d bytes taken at last, %d free", n, free)
		}
	}
}

// TakeFreed takes what got free after a file was cut or deleted, so that the
// disk is full again. A file system gives the space back only when it has
// written the change to the disk. changed names what was changed: the file, or
// its directory.
func TakeFreed(t *testing.T, take func() int64, changed string) {
	t.Helper()
	Sync(t, changed)
	untilFull(t, take, changed)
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
