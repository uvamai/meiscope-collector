// Package statedir reads and writes files in a directory that root and the
// collector's service share.
//
// The packaged service runs as a dynamic user that owns the state directory
// from its first start. Commands started with sudo work in the same
// directory. That user can put anything there at any time: a link, a pipe, a
// second name of a file elsewhere. So root opens the directory once and goes
// through that handle, never through a path; it checks what it has opened,
// not a name; and it gives away only files it has just made, through their
// open descriptor.
//
// On Windows there is no owner to hand files to and none of these checks.
package statedir

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
)

var (
	// ErrRefused is returned for an entry that is not what the collector
	// keeps under that name. Nothing was read, written or handed over.
	ErrRefused = errors.New("refused")
	// ErrTooLarge is returned for a file over the limit.
	ErrTooLarge = errors.New("too large")
	// ErrHandOver marks a file that could not be given to the owner of the
	// directory. The file was removed again.
	ErrHandOver = errors.New("hand it to the owner")
	// ErrLocked is returned when another process keeps a lock for too long.
	ErrLocked = errors.New("in use by another process")
)

// Dir is an open directory. It implements fsutil.FS for the names of its own
// entries, "." being the directory itself, so that fsutil.Replace and
// fsutil.CreateNew hand over what they write.
type Dir struct {
	root  *os.Root
	owner owner
	// give: new files are given to the owner of the directory.
	give bool
	// strict: somebody else than the caller can change the directory, and
	// the caller is root.
	strict bool
}

// Open opens the directory path.
func Open(path string) (*Dir, error) { return open(path, false) }

// Create opens the directory path and makes it, with mode 0700, if it is
// missing.
func Create(path string) (*Dir, error) { return open(path, true) }

func open(path string, create bool) (*Dir, error) {
	root, err := OpenRoot(path, create)
	if err != nil {
		return nil, err
	}
	d, err := New(root)
	if err != nil {
		_ = root.Close()
	}
	return d, err
}

// New returns the Dir for a directory that is open. Close closes root.
func New(root *os.Root) (*Dir, error) {
	st, err := root.Stat(".")
	if err != nil {
		return nil, err
	}
	d := &Dir{root: root, owner: ownerOf(st)}
	d.give, d.strict = shared(st)
	return d, nil
}

// Close closes the directory. Files and locks opened through it stay open.
func (d *Dir) Close() error { return d.root.Close() }

func (d *Dir) path(name string) string { return filepath.Join(d.root.Name(), name) }

func (d *Dir) refuse(name, why string) error {
	return fmt.Errorf("%s: %w: %s", d.path(name), ErrRefused, why)
}

// entry checks that name is the name of an entry and not a way to elsewhere.
func (d *Dir) entry(name string) error {
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name {
		return d.refuse(name, "not the name of an entry of this directory")
	}
	return nil
}

func (d *Dir) self(name string) error {
	if name != "." {
		return d.refuse(name, "only the directory itself is supported here")
	}
	return nil
}

// Mkdir implements fsutil.FS. Root makes no directories for another user:
// one cannot be handed over as safely as a file.
func (d *Dir) Mkdir(name string, perm fs.FileMode) error {
	if err := d.entry(name); err != nil {
		return err
	}
	if d.strict {
		return d.refuse(name, "the owner of the directory has to make it")
	}
	return d.root.Mkdir(name, perm)
}

// ReadDir implements fsutil.FS.
func (d *Dir) ReadDir(name string) ([]fs.DirEntry, error) {
	if err := d.self(name); err != nil {
		return nil, err
	}
	f, err := d.root.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	entries, err := f.ReadDir(entryLimit + 1)
	if len(entries) > entryLimit {
		return nil, d.refuse(name, fmt.Sprintf("more than %d entries", entryLimit))
	}
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return entries, err
}

// MaxEntries keeps another user from filling root's memory with names.
const MaxEntries = 100_000

// entryLimit is MaxEntries; a test lowers it.
var entryLimit = MaxEntries

// OpenFile implements fsutil.FS. It opens a file that is there, or makes one
// with O_CREATE and O_EXCL together. When root opens a file in a directory
// that others can change, the file has to be a regular one with a single name
// that is not a link. It has to belong to the owner of the directory, and to
// be only read it may belong to root as well: a file root changes in place is
// then always one its owner could change too. In a directory of root itself
// that others can change there is no such file, and none is changed in place.
func (d *Dir) OpenFile(name string, flag int, perm fs.FileMode) (fsutil.File, error) {
	f, err := d.open(name, flag, perm, false)
	if err != nil {
		return nil, err // not f: a nil *os.File in an interface is not nil
	}
	return f, nil
}

func (d *Dir) open(name string, flag int, perm fs.FileMode, lock bool) (*os.File, error) {
	if err := d.entry(name); err != nil {
		return nil, err
	}
	create := flag&os.O_CREATE != 0
	if create && flag&os.O_EXCL == 0 || flag&os.O_TRUNC != 0 {
		return nil, d.refuse(name, "it would be changed before it is checked")
	}
	if create {
		return d.create(name, flag, perm)
	}
	for range 10 {
		// Not waiting: opening a pipe would block until somebody writes to it.
		f, err := d.root.OpenFile(name, flag|nonblock, 0)
		if err != nil {
			return nil, err
		}
		again, err := d.check(f, name, flag&(os.O_WRONLY|os.O_RDWR) != 0, lock)
		if err == nil && !again {
			return f, nil
		}
		_ = f.Close()
		if err != nil {
			return nil, err
		}
	}
	return nil, d.refuse(name, "it keeps changing")
}

// check looks at the open file f. again means that name was given to another
// file in the meantime, as every replacement does.
func (d *Dir) check(f *os.File, name string, write, lock bool) (again bool, err error) {
	st, err := f.Stat()
	if err != nil {
		return false, err
	}
	if !st.Mode().IsRegular() {
		return false, d.refuse(name, "not a regular file")
	}
	if !d.strict && !lock {
		return false, nil
	}
	if at, err := d.root.Lstat(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	} else if err == nil && at.Mode()&fs.ModeSymlink != 0 {
		return false, d.refuse(name, "it is a link")
	} else if err != nil || !os.SameFile(at, st) {
		return true, nil
	}
	if !d.strict {
		return false, nil
	}
	if o := ownerOf(st); o.uid != d.owner.uid && (write || o.uid != 0) {
		return false, d.refuse(name, fmt.Sprintf("it belongs to uid %d, not to the owner of the directory (uid %d)", o.uid, d.owner.uid))
	}
	if write && !lock && d.owner.uid == 0 {
		return false, d.refuse(name, "other users can change the directory")
	}
	// A lock has no content, and nobody acts on it.
	if lock || links(st) == 1 {
		return false, nil
	}
	// A crash in CreateNew leaves the temporary name as a second one.
	if err := d.clean(name, func(e fs.FileInfo) bool { return os.SameFile(e, st) }); err != nil {
		return false, err
	}
	if st, err = f.Stat(); err != nil {
		return false, err
	}
	if links(st) != 1 {
		return false, d.refuse(name, "it has a second name (hard link)")
	}
	return false, nil
}

// create makes a new file and gives it away at once: the owner of the
// directory reads and can replace the finished file anyway.
func (d *Dir) create(name string, flag int, perm fs.FileMode) (*os.File, error) {
	f, err := d.root.OpenFile(name, flag, perm)
	if err != nil {
		return nil, err
	}
	err = f.Chmod(perm) // whatever the umask is
	if err == nil && d.give {
		if err = d.owner.take(f); err != nil {
			err = fmt.Errorf("%w of %s: %w", ErrHandOver, d.root.Name(), err)
		}
	}
	if err != nil {
		_ = f.Close()
		_ = d.root.Remove(name)
		return nil, err
	}
	return f, nil
}

// CreateTemp implements fsutil.FS.
func (d *Dir) CreateTemp(dir, pattern string) (fsutil.File, string, error) {
	if err := d.self(dir); err != nil {
		return nil, "", err
	}
	for range 100 {
		name := strings.Replace(pattern, "*", rand.Text(), 1)
		f, err := d.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		return f, name, err
	}
	return nil, "", fmt.Errorf("no free temporary name in %s: %w", d.root.Name(), fs.ErrExist)
}

// Rename implements fsutil.FS. Whatever has the name to is replaced, a link
// itself and not what it points at.
func (d *Dir) Rename(from, to string) error {
	if err := errors.Join(d.entry(from), d.entry(to)); err != nil {
		return err
	}
	return d.root.Rename(from, to)
}

// Link gives the file from the second name to, if to is free.
func (d *Dir) Link(from, to string) error {
	if err := errors.Join(d.entry(from), d.entry(to)); err != nil {
		return err
	}
	return d.root.Link(from, to)
}

// Remove implements fsutil.FS.
func (d *Dir) Remove(name string) error {
	if err := d.entry(name); err != nil {
		return err
	}
	return d.root.Remove(name)
}

// SyncDir implements fsutil.FS.
func (d *Dir) SyncDir(name string) error {
	if err := d.self(name); err != nil {
		return err
	}
	return syncRoot(d.root)
}

// Read returns the content of the file name, which has at most limit bytes,
// and its mode. Errors never contain any of the content.
func (d *Dir) Read(name string, limit int64) ([]byte, fs.FileMode, error) {
	f, err := d.open(name, os.O_RDONLY, 0, false)
	if err != nil {
		return nil, 0, err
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
		return nil, 0, fmt.Errorf("%s: %w: more than %d KiB", d.path(name), ErrTooLarge, limit>>10)
	}
	return b, st.Mode(), nil
}

// temporaryFor says whether entry is a temporary name of the file name.
func temporaryFor(name, entry string) bool {
	random, ok := strings.CutPrefix(entry, "."+name+"-")
	return ok && !strings.Contains(random, "-")
}

// Leftovers reports whether there are temporary files of one of names: from a
// crash, or of somebody who is writing right now.
func (d *Dir) Leftovers(names ...string) (bool, error) {
	entries, err := d.ReadDir(".")
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(entries, func(e fs.DirEntry) bool {
		return slices.ContainsFunc(names, func(n string) bool { return temporaryFor(n, e.Name()) })
	}), nil
}

// Clean removes the temporary files that a crash left while name was
// written. The caller holds the lock under which name is written.
func (d *Dir) Clean(name string) error {
	return d.clean(name, func(fs.FileInfo) bool { return true })
}

func (d *Dir) clean(name string, which func(fs.FileInfo) bool) error {
	entries, err := d.ReadDir(".")
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !temporaryFor(name, e.Name()) {
			continue
		}
		st, err := d.root.Lstat(e.Name())
		if err == nil && st.Mode().IsRegular() && which(st) {
			err = d.root.Remove(e.Name())
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Mode says who may hold a lock at the same time.
type Mode int

// Exclusive is for one holder, Shared for any number of them.
const (
	Exclusive Mode = iota
	Shared
)

// Lock is a held lock. It ends with Unlock or with the process, however that
// ends.
type Lock struct{ f *os.File }

// Unlock gives the lock back. The file stays: a lock that is removed while
// somebody waits for it protects nothing.
func (l *Lock) Unlock() error { return l.f.Close() }

const lockPoll = 50 * time.Millisecond

// Lock takes the lock whose file is name and makes the file if it is missing.
// It waits at most for wait, then returns ErrLocked; with 0 it does not wait.
func (d *Dir) Lock(ctx context.Context, name string, mode Mode, wait time.Duration) (*Lock, error) {
	end := time.Now().Add(wait)
	for {
		l, err := d.tryLock(name, mode)
		if l != nil || err != nil {
			return l, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !time.Now().Before(end) {
			return nil, fmt.Errorf("%s: %w (waited %s)", d.path(name), ErrLocked, wait)
		}
		select {
		case <-ctx.Done():
		case <-time.After(lockPoll):
		}
	}
}

// tryLock returns nil and no error when somebody else has the lock.
func (d *Dir) tryLock(name string, mode Mode) (*Lock, error) {
	f, err := d.openLock(name)
	if err != nil {
		return nil, fmt.Errorf("lock: %w", err)
	}
	ok, err := lockFile(f, mode)
	if ok {
		// The name may have been given to another file since it was opened;
		// others would then lock that one.
		again, cerr := d.check(f, name, true, true)
		if cerr == nil && !again {
			if d.give {
				_ = d.Clean(name) // what a crash left; nothing depends on it
			}
			return &Lock{f}, nil
		}
		err = cerr
	}
	_ = f.Close()
	if err != nil {
		return nil, fmt.Errorf("lock %s: %w", d.path(name), err)
	}
	return nil, nil
}

func (d *Dir) openLock(name string) (*os.File, error) {
	var last error
	for range 10 {
		f, err := d.open(name, os.O_RDWR, 0, true)
		if errors.Is(err, fs.ErrPermission) {
			return nil, fmt.Errorf("%w. If the file belongs to another user, stop the collector, remove the file and start the collector again", err)
		}
		if errors.Is(err, ErrRefused) {
			return nil, fmt.Errorf("%w. Stop the collector, remove the file and start the collector again", err)
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return f, err
		}
		if d.give {
			// Never there with the wrong owner, not even for a moment.
			err = fsutil.CreateNew(d, name, nil)
		} else if f, err = d.create(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600); err == nil {
			return f, nil
		}
		// Another process may have made the lock and cleaned up in between.
		if err != nil && !errors.Is(err, fs.ErrExist) && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		last = err
	}
	return nil, fmt.Errorf("%w (%w)", d.refuse(name, "it is a link that leads nowhere, or it keeps changing"), last)
}
