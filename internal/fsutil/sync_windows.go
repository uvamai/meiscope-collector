package fsutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// NamesCanBeLost says whether a power loss within seconds can take back a new
// or replaced file although every call reported success.
const NamesCanBeLost = true

// Windows promises nowhere that a name is on the disk after a call. Writing out
// the file under its new name, and then the directory, is the most there is: a
// power loss within seconds may still take a new or replaced file back.

// SyncName implements NameSyncer.
func (OS) SyncName(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0) // #nosec G304 -- the caller's own state directory
	return FlushName(f, err, filepath.Dir(path))
}

// FlushName writes out the file f, closes it, and writes out its directory. err is
// the error with which f was opened.
func FlushName(f *os.File, err error, dir string) error {
	if err != nil {
		return flushed(err, syncDir(dir))
	}
	return flushed(f.Sync(), f.Close(), syncDir(dir))
}

// fsyncDir makes the entries of dir durable, or says that it did not.
func fsyncDir(dir string) error { return flushed(flushDir(dir)) }

func flushDir(dir string) error {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: dir, Err: err}
	}
	err = windows.FlushFileBuffers(h)
	if err = errors.Join(err, windows.CloseHandle(h)); err != nil {
		return &os.PathError{Op: "sync", Path: dir, Err: err}
	}
	return nil
}

// flushed joins the errors of a flush. Each is judged by itself: when one is an
// error of the disk, the result is not ErrNotFlushed.
func flushed(errs ...error) error {
	var not, bad error
	for _, err := range errs {
		if notPossible(err) {
			not = errors.Join(not, err)
		} else {
			bad = errors.Join(bad, err)
		}
	}
	if bad != nil || not == nil {
		return bad
	}
	return fmt.Errorf("%w: %w", ErrNotFlushed, not)
}

func notPossible(err error) bool {
	for _, e := range []error{ErrNotFlushed, windows.ERROR_SHARING_VIOLATION, windows.ERROR_ACCESS_DENIED, windows.ERROR_INVALID_FUNCTION, windows.ERROR_NOT_SUPPORTED} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}
