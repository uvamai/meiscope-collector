//go:build windows

package statedir

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
	"unsafe"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
)

const nonblock = 0

// owner is empty on Windows, which has no POSIX owners.
type owner struct{}

// inspect sets nothing yet: no directory is strict on Windows.
func (d *Dir) inspect() error { return nil }

func (d *Dir) mayUse(*os.File, use) (why string, err error) { return "", nil }

func links(*os.File) (uint64, error) { return 1, nil }

func (d *Dir) exchanged(*os.File, string) (bool, error) { return false, nil }

func (d *Dir) makeFile(name string, flag int, perm fs.FileMode) (*os.File, error) {
	f, err := d.root.OpenFile(name, flag, perm)
	if err != nil {
		return nil, err
	}
	return f, f.Chmod(perm)
}

func (d *Dir) makeDir(name string, perm fs.FileMode) error { return d.root.Mkdir(name, perm) }

// syncRoot does nothing: Windows cannot sync a directory.
func syncRoot(*os.Root) error { return nil }

// OpenRoot opens the directory path; with create it makes what is missing.
func OpenRoot(path string, create bool) (*os.Root, error) {
	if create {
		if err := fsutil.MkdirAll(fsutil.OS{}, path, 0o700); err != nil {
			return nil, err
		}
	}
	return os.OpenRoot(path)
}

// The standard library has no call for it. kernel32 is always loaded from the
// system's own directory.
var lockFileEx = syscall.NewLazyDLL("kernel32.dll").NewProc("LockFileEx")

const (
	failImmediately = 1
	exclusiveLock   = 2
	errLockHeld     = syscall.Errno(33) // ERROR_LOCK_VIOLATION
)

// lockFile takes the lock on f if it is free. Windows gives it back when the
// file is closed, also after a crash.
func lockFile(f *os.File, mode Mode) (bool, error) {
	flags := uintptr(failImmediately)
	if mode == Exclusive {
		flags |= exclusiveLock
	}
	c, err := f.SyscallConn()
	if err != nil {
		return false, err
	}
	var lerr error
	err = c.Control(func(fd uintptr) {
		var o syscall.Overlapped
		if ok, _, e := lockFileEx.Call(fd, flags, 0, 1, 0, uintptr(unsafe.Pointer(&o))); ok == 0 { //nolint:gosec // the call needs the address
			lerr = e
		}
	})
	if err = errors.Join(err, lerr); errors.Is(err, errLockHeld) {
		return false, nil
	}
	return err == nil, err
}
