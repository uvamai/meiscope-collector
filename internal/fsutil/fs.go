package fsutil

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// FS is the part of a file system that durable state needs. OS is the real
// one; package powerloss has one that forgets what was not synced.
type FS interface {
	Mkdir(dir string, perm fs.FileMode) error
	ReadDir(dir string) ([]fs.DirEntry, error)
	OpenFile(name string, flag int, perm fs.FileMode) (File, error)
	// CreateTemp makes a new file as os.CreateTemp does and returns its path.
	CreateTemp(dir, pattern string) (File, string, error)
	Rename(from, to string) error
	Remove(name string) error
	// SyncDir makes the entries of dir durable.
	SyncDir(dir string) error
}

// File is an open file of an FS.
type File interface {
	io.ReaderAt
	io.WriterAt
	io.Closer
	Stat() (fs.FileInfo, error)
	Truncate(size int64) error
	Sync() error
}

// OS is the real file system.
type OS struct{}

type osFile struct{ *os.File }

func (f osFile) Sync() error { return syncFile(f.File) }

// Mkdir implements FS.
func (OS) Mkdir(dir string, perm fs.FileMode) error { return os.Mkdir(dir, perm) }

// ReadDir implements FS.
func (OS) ReadDir(dir string) ([]fs.DirEntry, error) { return os.ReadDir(dir) }

// OpenFile implements FS.
func (OS) OpenFile(name string, flag int, perm fs.FileMode) (File, error) {
	f, err := os.OpenFile(name, flag, perm) // #nosec G304 -- the caller's own state directory
	if err != nil {
		return nil, err
	}
	return osFile{f}, nil
}

// CreateTemp implements FS.
func (OS) CreateTemp(dir, pattern string) (File, string, error) {
	f, err := createTemp(dir, pattern)
	if err != nil {
		return nil, "", err
	}
	return osFile{f}, f.Name(), nil
}

// Rename implements FS.
func (OS) Rename(from, to string) error {
	return WhileInUse(func() error { return os.Rename(from, to) })
}

// Remove implements FS.
func (OS) Remove(name string) error { return WhileInUse(func() error { return os.Remove(name) }) }

// Link gives the file from the second name to, if to is free.
func (OS) Link(from, to string) error { return os.Link(from, to) }

// SameFile reports whether a and b, from ReadDir, are the same file.
func (OS) SameFile(a, b fs.FileInfo) bool { return os.SameFile(a, b) }

// SyncDir implements FS.
func (OS) SyncDir(dir string) error { return passNotFlushed(syncDir(dir)) }

// Replace writes b to path durably: a temporary file in the same directory is
// written, synced and renamed over path, so a crash leaves either the old or
// the new content, never a torn file. The directory is then fsynced too
// without that, a power loss right after a successful rename can still
// bring the old content back on some POSIX file systems. The temporary name is
// "." + the name + "-" and random digits; a crash can leave it behind.
//
// When only the last step fails, path already has the new content, and the error
// is ErrNotSynced.
func Replace(fsys FS, path string, b []byte) error {
	name, err := writeTemp(fsys, path, b)
	if err != nil {
		return err
	}
	if err := fsys.Rename(name, path); err != nil {
		_ = fsys.Remove(name)
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := syncParent(fsys, path); err != nil {
		return fmt.Errorf("%w: %w", ErrNotSynced, err)
	}
	return nil
}

// ErrNotSynced means that Replace has put the new content in its place, but a power loss
// can still bring the old one back.
var ErrNotSynced = errors.New("replaced, but not safe from a power loss")

// LinkFS is an FS that can give a file a second name.
type LinkFS interface {
	FS
	// Link gives the file from the second name to, and fails with
	// fs.ErrExist if to exists.
	Link(from, to string) error
}

// CreateNew writes b durably to path if nothing has that name yet; otherwise
// the error is fs.ErrExist and path is not touched. The file is there with its
// whole content or not at all. A crash can leave the temporary name behind, on
// its own or as a second name of the file.
func CreateNew(fsys LinkFS, path string, b []byte) error {
	name, err := writeTemp(fsys, path, b)
	if err != nil {
		return err
	}
	err = fsys.Link(name, path)
	_ = fsys.Remove(name)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	return syncParent(fsys, path)
}

// writeTemp writes b to a new synced file beside path and returns its name.
func writeTemp(fsys FS, path string, b []byte) (string, error) {
	tmp, name, err := fsys.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return "", fmt.Errorf("write %s: %w", path, err)
	}
	_, werr := tmp.WriteAt(b, 0)
	serr := tmp.Sync()
	if err := errors.Join(werr, serr, tmp.Close()); err != nil {
		_ = fsys.Remove(name)
		return "", fmt.Errorf("write %s: %w", path, err)
	}
	return name, nil
}

// ErrNotFlushed means that nothing is wrong with the disk, but that the system did
// not write a name out: somebody has the file open, this user may not do it, or
// the file system has no such call. Only on Windows. Replace, CreateNew and
// SyncDir pass over it; whoever must know asks SyncName.
var ErrNotFlushed = errors.New("the system did not write the name of the file to the disk")

// NameSyncer is an FS that needs more than SyncDir to make a name durable that a
// file has just got.
type NameSyncer interface {
	// SyncName makes the file path and its name durable. The error is
	// ErrNotFlushed only when there is no other one.
	SyncName(path string) error
}

// SyncName makes the name of the file path durable. Only nil means that it was
// done; after ErrNotFlushed it is worth another try.
func SyncName(fsys FS, path string) error {
	at, err := filepath.Dir(path), error(nil)
	if n, ok := fsys.(NameSyncer); ok {
		at, err = path, n.SyncName(path)
	} else {
		err = fsys.SyncDir(at)
	}
	if err != nil {
		return fmt.Errorf("sync %s: %w", at, err)
	}
	return nil
}

func syncParent(fsys FS, path string) error { return passNotFlushed(SyncName(fsys, path)) }

func passNotFlushed(err error) error {
	if errors.Is(err, ErrNotFlushed) {
		return nil
	}
	return err
}

// MkdirAll creates dir and its missing parents durably. The entry of a dir
// that exists is synced as well, because the process that made it may have died
// before it did so; when the parent may not be read, that is left out.
func MkdirAll(fsys FS, dir string, perm fs.FileMode) error {
	parent := filepath.Dir(dir)
	err := fsys.Mkdir(dir, perm)
	if errors.Is(err, fs.ErrNotExist) && parent != dir {
		if err = MkdirAll(fsys, parent, perm); err == nil {
			err = fsys.Mkdir(dir, perm)
		}
	}
	existed := errors.Is(err, fs.ErrExist)
	if err != nil && !existed {
		return err
	}
	if err := fsys.SyncDir(parent); err != nil && (!existed || !errors.Is(err, fs.ErrPermission)) {
		return fmt.Errorf("sync %s: %w", parent, err)
	}
	return nil
}
