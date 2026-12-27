// Package logfile writes JSON log lines to a file that is rotated when it
// reaches a size limit.
package logfile

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
)

const (
	// DefaultMaxBytes is the size a log file may reach before it is rotated.
	DefaultMaxBytes = 10 << 20 // 10 MiB
	// DefaultKeep is how many files are kept, the current one included.
	DefaultKeep = 5
)

// ErrClosed is returned by Write after Close.
var ErrClosed = errors.New("logfile: file closed")

// Seams for tests, which inject failures that cannot be provoked portably.
var (
	renameFile = os.Rename
	openFileFn = os.OpenFile
	writeFile  = func(f *os.File, p []byte) (int, error) { return f.Write(p) }
)

// File is a rotating log file. One Write is one line and is never split over
// two files. It is safe for use by several goroutines.
type File struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	keep     int
	clock    clock.Clock

	closed  bool
	f       *os.File
	size    int64
	partial bool      // the current file does not end in a newline
	lastTry time.Time // the last failed rotation; zero if none
	lastErr error     // the error of the last failed rotation; nil if none
}

// Open opens the log file at path for appending, rotating when a line would
// take the file over maxBytes. keep files are kept. A maxBytes or keep of zero
// or less means the default. A file that is already at path is continued.
func Open(path string, maxBytes int64, keep int) (*File, error) {
	return openFile(path, maxBytes, keep, clock.System{})
}

func openFile(path string, maxBytes int64, keep int, c clock.Clock) (*File, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	if keep <= 0 {
		keep = DefaultKeep
	}
	f := &File{path: path, maxBytes: maxBytes, keep: keep, clock: c}
	if err := f.finishPending(); err != nil {
		f.lastErr = err // the next rotation tries again and reports it
	}
	if err := f.openBase(); err != nil {
		return nil, err
	}
	return f, nil
}

// Write writes one line, rotating first when the line would take the file over
// the limit. A line longer than the limit is still written whole.
func (f *File) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, ErrClosed
	}
	if f.f == nil {
		if err := f.openBase(); err != nil {
			return 0, err
		}
	}
	if len(p) > 0 && f.size > 0 && f.size+int64(len(p)) > f.maxBytes && f.mayRotate() {
		if err := f.rotate(); err != nil {
			return 0, err
		}
	}
	if f.partial {
		if _, err := writeFile(f.f, []byte("\n")); err != nil {
			return 0, err
		}
		f.size++
		f.partial = false
	}
	n, err := writeFile(f.f, p)
	f.size += int64(n)
	if n > 0 {
		f.partial = p[n-1] != '\n'
	}
	return n, err
}

// Close closes the file. Further writes fail with ErrClosed.
func (f *File) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	f.closed = true
	if f.f == nil {
		return nil
	}
	err := f.f.Close()
	f.f = nil
	return err
}

// RotationError returns the error of the last rotation that failed, or nil
// after a rotation that worked. It is safe for use by several goroutines.
func (f *File) RotationError() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastErr
}

// mayRotate reports whether enough time has passed since the last failed
// rotation to try again: a failed rotation is retried at most once a minute.
// A clock that was set back also ends the wait.
func (f *File) mayRotate() bool {
	if f.lastTry.IsZero() {
		return true
	}
	d := f.clock.Now().Sub(f.lastTry)
	return d >= time.Minute || d < 0
}

// rotate closes the current file, moves it to the pending name, moves the
// pending file and the older files up one and opens a fresh file. When a
// rename fails the present file is kept or reopened and the next write still
// lands there; the rename is tried again at the next line over the limit, at
// most once a minute.
func (f *File) rotate() error {
	if f.f != nil {
		_ = f.f.Close()
		f.f = nil
	}
	f.lastTry = f.clock.Now()
	// A pending file left by a crash or a failed earlier step is finished
	// first, so its lines are never lost.
	rerr := f.finishPending()
	if rerr == nil {
		rerr = renameFile(f.path, f.nameNext())
	}
	if rerr == nil {
		rerr = f.promote()
	}
	if rerr != nil {
		f.lastErr = rerr
		return f.openBase()
	}
	f.lastTry = time.Time{}
	f.lastErr = nil
	return f.openBase()
}

// finishPending moves a pending file to the first rotated name, shifting the
// older files up one and dropping the oldest. It reports nil when there is
// none.
func (f *File) finishPending() error {
	if _, err := os.Stat(f.nameNext()); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return f.promote()
}

// promote moves the pending file to the first rotated name. The older files
// move up one, but only as far as the first free name; the oldest is replaced
// only when there is none. So a try after a failed one drops nothing more.
func (f *File) promote() error {
	if f.keep <= 1 {
		_ = os.Remove(f.nameNext())
		return nil
	}
	free := 1
	for ; free < f.keep; free++ {
		if _, err := os.Lstat(f.name(free)); errors.Is(err, os.ErrNotExist) {
			break
		}
	}
	free = min(free, f.keep-1) // none is free: the oldest is replaced
	for i := free - 1; i >= 1; i-- {
		if err := renameFile(f.name(i), f.name(i+1)); err != nil {
			return err
		}
	}
	return renameFile(f.nameNext(), f.name(1))
}

// name returns the path of file number i: 0 is the base path, 1 and up are the
// rotated files, with the number before the extension.
func (f *File) name(i int) string {
	if i == 0 {
		return f.path
	}
	return f.insertBeforeExt(strconv.Itoa(i))
}

// nameNext returns the pending name the present file is renamed to during a
// rotation.
func (f *File) nameNext() string {
	return f.insertBeforeExt("next")
}

// insertBeforeExt puts s between the base path and its extension, so that
// x.log becomes x.s.log and x becomes x.s.
func (f *File) insertBeforeExt(s string) string {
	if ext := filepath.Ext(f.path); ext != "" {
		return f.path[:len(f.path)-len(ext)] + "." + s + ext
	}
	return f.path + "." + s
}

// openBase opens the base file for appending and records its size and whether
// it ends in a newline. New files get mode 0600.
func (f *File) openBase() error {
	fl, err := openFileFn(f.path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	st, err := fl.Stat()
	if err != nil {
		_ = fl.Close()
		return err
	}
	f.f = fl
	f.size = st.Size()
	var last [1]byte
	_, err = fl.ReadAt(last[:], max(f.size-1, 0))
	f.partial = err == nil && last[0] != '\n'
	return nil
}
