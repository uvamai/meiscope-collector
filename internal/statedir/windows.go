//go:build windows

package statedir

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/winsec"
)

const nonblock = 0

// posix holds on Windows what package winsec says about the directory.
type posix struct{ place *winsec.Place }

// refusal is a refusal of package winsec, which is an ErrRefused here too.
type refusal struct{ error }

func (r refusal) Unwrap() error        { return r.error }
func (r refusal) Is(target error) bool { return target == ErrRefused }

func ours(err error) error {
	if errors.Is(err, winsec.ErrRefused) {
		return refusal{err}
	}
	return err
}

// inspect finds out whose directory it is. All of its files are checked,
// whoever runs the program.
func (d *Dir) inspect() error {
	p, err := winsec.In(d.root)
	d.place, d.strict = p, true
	return ours(err)
}

func (d *Dir) mayUse(f *os.File, _ use) (why string, err error) {
	return "", ours(d.place.Check(f, d.setup))
}

// links: mayUse has refused a file with a second name.
func links(*os.File) (uint64, error) { return 1, nil }

// exchanged: Windows gives the service no second name for a file that it may
// not write, and it cannot remove one either.
func (d *Dir) exchanged(*os.File, string) (bool, error) { return false, nil }

// WhoMade says who can have written the file name, which an administrator sets
// up.
func (d *Dir) WhoMade(name string) (winsec.Maker, error) {
	m, err := d.place.WhoMade(name)
	return m, ours(err)
}

func (d *Dir) makeFile(name string, _ int, _ fs.FileMode) (*os.File, error) {
	f, err := d.place.Create(name, d.setup)
	return f, ours(err)
}

func (d *Dir) makeDir(name string, perm fs.FileMode) error {
	if d.place.State() {
		return d.refuse(name, "no directory is made here")
	}
	return d.root.Mkdir(name, perm)
}

func (d *Dir) link(from, to string) error {
	return ours(fsutil.WhileInUse(func() error { return d.place.RenameNew(from, to) }))
}

func plainName(name string) bool { return winsec.PlainName(name) }

func syncRoot(root *os.Root) error { return fsutil.OS{}.SyncDir(root.Name()) }

var _ fsutil.NameSyncer = (*Dir)(nil)

// SyncName implements fsutil.NameSyncer.
func (d *Dir) SyncName(name string) error {
	if err := d.entry(name); err != nil {
		return err
	}
	f, err := d.root.OpenFile(name, os.O_RDWR, 0)
	return fsutil.FlushName(f, err, d.root.Name())
}

// KeptFile is in every state directory. The service cannot remove it, and
// Windows makes a junction only of an empty directory.
const KeptFile = "do-not-delete.txt"

// OpenRoot opens the directory path, but never through a link; with create it
// makes what is missing. An administrator makes the state directory of the
// service below one that the service only reads.
func OpenRoot(path string, create bool) (*os.Root, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if create {
		if err := makeMissing(path); err != nil {
			return nil, ours(err)
		}
	}
	root, err := winsec.OpenDir(path)
	if err != nil {
		return nil, ours(err)
	}
	if create {
		if err := keep(root); err != nil {
			_ = root.Close()
			return nil, ours(err)
		}
	}
	return root, nil
}

func makeMissing(path string) error {
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) { //nolint:gosec // the directory that a setting names
		return err // what is there is checked when it is opened
	}
	above, err := winsec.OpenRoot(filepath.Dir(path), winsec.ServiceReads)
	if err == nil {
		_ = above.Close()
	}
	if err == nil || !winsec.OwnDirectories {
		return winsec.MakeDir(path, winsec.ServiceWrites)
	}
	return fsutil.MkdirAll(fsutil.OS{}, path, 0o700)
}

// keep makes KeptFile in a state directory if it is missing.
func keep(root *os.Root) error {
	d, err := New(root)
	if err != nil || !d.place.State() {
		return err
	}
	d = d.ForSetup()
	if _, _, err := d.Read(KeptFile, MaxSetup); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := d.place.Create(KeptFile, true)
	if errors.Is(err, fs.ErrExist) || errors.Is(err, winsec.ErrNeedsAdmin) {
		return nil // the service goes on without it
	}
	if err != nil {
		return err
	}
	_, err = f.WriteString("The collector needs this file. It keeps this directory from being replaced.\r\n")
	return errors.Join(err, f.Close())
}

// ReadFile returns the content of the file path, which a person or a setting
// names, and its mode. The file has at most limit bytes. Only the system,
// administrators and the user who runs the command may be able to change it.
// No link is followed. Errors name the file and what is wrong, never any of
// the content.
func ReadFile(path string, limit int64) ([]byte, fs.FileMode, error) {
	f, err := winsec.OpenTrusted(path)
	if err != nil {
		return nil, 0, ours(err)
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, 0, err
	}
	if int64(len(b)) > limit {
		return nil, 0, fmt.Errorf("%s: %w: more than %d KiB", path, ErrTooLarge, limit>>10)
	}
	return b, st.Mode(), nil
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
