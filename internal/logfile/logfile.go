// Package logfile writes JSON log lines to a file that is rotated when it
// reaches a size limit.
package logfile

import (
	"errors"
	"os"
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

	f       *os.File
	size    int64
	lastTry time.Time // the last failed rotation; zero if none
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
	if f.f == nil {
		return 0, ErrClosed
	}
	if len(p) > 0 && f.size > 0 && f.size+int64(len(p)) > f.maxBytes && f.mayRotate() {
		if err := f.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := writeFile(f.f, p)
	f.size += int64(n)
	return n, err
}

// Close closes the file. Further writes fail with ErrClosed.
func (f *File) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.f == nil {
		return nil
	}
	err := f.f.Close()
	f.f = nil
	return err
}

// mayRotate reports whether enough time has passed since the last failed
// rotation to try again: a failed rotation is retried at most once a minute.
func (f *File) mayRotate() bool {
	return f.lastTry.IsZero() || f.clock.Now().Sub(f.lastTry) >= time.Minute
}

// rotate closes the current file, moves it and the older files up one and
// opens a fresh file. On a failed rename it keeps the present file and the
// next write still lands there; the rename is tried again at the next line
// that is over the limit, at most once a minute.
func (f *File) rotate() error {
	if f.f != nil {
		_ = f.f.Close()
		f.f = nil
	}
	if err := f.shift(); err != nil {
		f.lastTry = f.clock.Now()
		return f.openBase()
	}
	f.lastTry = time.Time{}
	return f.openBase()
}

// shift moves path to path.1.log, path.1.log to path.2.log and so on, and
// drops the oldest. The current file is already closed, so this works on
// Windows.
func (f *File) shift() error {
	_ = os.Remove(f.name(f.keep - 1))
	for i := f.keep - 2; i >= 0; i-- {
		if err := renameFile(f.name(i), f.name(i+1)); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
	}
	return nil
}

// name returns the path of file number i: 0 is the base path, 1 and up are
// the rotated files.
func (f *File) name(i int) string {
	if i == 0 {
		return f.path
	}
	return f.path + "." + strconv.Itoa(i) + ".log"
}

// openBase opens the base file for appending and records its size. New files
// get mode 0600.
func (f *File) openBase() error {
	fl, err := os.OpenFile(f.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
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
	return nil
}
