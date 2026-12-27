package fsutil

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// Windows promises nowhere that a name is on the disk after a call. Writing out
// the file under its new name, and then the directory, is the most there is: a
// power loss within seconds may still take a new or replaced file back.

// SyncName implements NameSyncer.
func (OS) SyncName(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0) // #nosec G304 -- the caller's own state directory
	if err == nil {
		err = errors.Join(f.Sync(), f.Close())
	}
	return errors.Join(Possible(err), syncDir(filepath.Dir(path)))
}

// fsyncDir makes the entries of dir durable as far as this user and the file
// system allow it.
func fsyncDir(dir string) error { return Possible(flushDir(dir)) }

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

// Possible returns nil for an error that says only that a flush is not to be had
// here: somebody has the file open, this user may not write, or the file system
// has no such call. An error of the disk stays one.
func Possible(err error) error {
	for _, e := range []error{windows.ERROR_SHARING_VIOLATION, windows.ERROR_ACCESS_DENIED, windows.ERROR_INVALID_FUNCTION, windows.ERROR_NOT_SUPPORTED} {
		if errors.Is(err, e) {
			return nil
		}
	}
	return err
}
