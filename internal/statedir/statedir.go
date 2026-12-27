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
// What the owner of a file may be, and how a new file gets its owner and
// rights, differs between the systems. Each has its own inspect, mayUse,
// links, exchanged, link, makeFile and makeDir; everything else here is common. They look at
// the open file, never at a name. On Windows package winsec checks owner and
// access list; the administrator and the service have both their rights from
// the making of a file on, and nothing is handed over.
package statedir

import (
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

	errNoNames = fmt.Errorf("the file system does not say how many names a file has: %w", errors.ErrUnsupported)
)

// Dir is an open directory. It implements fsutil.FS for the names of its own
// entries, "." being the directory itself, so that fsutil.Replace and
// fsutil.CreateNew hand over what they write.
type Dir struct {
	root *os.Root
	posix
	// give: new files are given to the owner of the directory.
	give bool
	// strict: somebody else than the caller can change the directory, and
	// the caller is root.
	strict bool
	// setup: see ForSetup.
	setup bool
}

// Limits for files that commands read.
const (
	MaxSetup = 1 << 20  // credentials and settings
	MaxFile  = 16 << 20 // everything else
)

// ForSetup returns the same directory for files that an administrator sets up
// and the service only reads. On Windows the service can then never change
// them, and one that it could change is refused. On other systems nothing
// differs: root replaces such a file, and the service owns it.
func (d *Dir) ForSetup() *Dir {
	s := *d
	s.setup = true
	return &s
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
	d := &Dir{root: root}
	if err := d.inspect(); err != nil {
		return nil, err
	}
	return d, nil
}

// use says what an entry that is there is opened for.
type use int

const (
	useRead  use = iota
	useWrite     // it is changed in place
	useLock      // it has no content, and nobody acts on it
)

// Close closes the directory. Files and locks opened through it stay open.
func (d *Dir) Close() error { return d.root.Close() }

func (d *Dir) path(name string) string { return filepath.Join(d.root.Name(), name) }

func (d *Dir) refuse(name, why string) error {
	return fmt.Errorf("%s: %w: %s", d.path(name), ErrRefused, why)
}

// entry checks that name is the name of an entry and not a way to elsewhere.
func (d *Dir) entry(name string) error {
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name || !plainName(name) {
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

// Mkdir implements fsutil.FS. Root makes no directories for another user.
func (d *Dir) Mkdir(name string, perm fs.FileMode) error {
	if err := d.entry(name); err != nil {
		return err
	}
	return d.makeDir(name, perm)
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
	u := useRead
	if flag&(os.O_WRONLY|os.O_RDWR) != 0 {
		u = useWrite
	}
	f, err := d.open(name, flag, perm, u)
	if err != nil {
		return nil, err // not f: a nil *os.File in an interface is not nil
	}
	return f, nil
}

// maxLook is how long a file that keeps changing is looked at.
const maxLook = 5 * time.Second

func (d *Dir) open(name string, flag int, perm fs.FileMode, u use) (*os.File, error) {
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
	end := time.Now().Add(maxLook)
	known := false // whether the names could be counted at least once
	for try := 0; try < 10 && (try < 2 || time.Now().Before(end)); try++ {
		// Not waiting: opening a pipe would block until somebody writes to it.
		var f *os.File
		err := fsutil.WhileInUse(func() (err error) { f, err = d.root.OpenFile(name, flag|nonblock, 0); return err })
		if err != nil {
			if at, lerr := d.root.Lstat(name); d.strict && lerr == nil && at.Mode()&fs.ModeSymlink != 0 {
				return nil, d.refuse(name, "it is a link")
			}
			return nil, err
		}
		again, err := d.check(f, name, u)
		if err == nil && !again {
			return f, nil
		}
		_ = f.Close()
		if errors.Is(err, errNoNames) {
			// Replaced after it was opened, unless it is always like that. A
			// rename that is under way may need a moment: until it is complete,
			// the name still leads to the file without names.
			time.Sleep(time.Duration(try+1) * time.Millisecond)
			continue
		}
		if err != nil {
			return nil, err
		}
		known = true
	}
	if !known {
		return nil, fmt.Errorf("%s: %w", d.path(name), errNoNames)
	}
	return nil, d.refuse(name, "it keeps changing")
}

// check looks at the open file f. again means that name was given to another
// file in the meantime, as every replacement does.
func (d *Dir) check(f *os.File, name string, u use) (again bool, err error) {
	st, err := f.Stat()
	if err != nil {
		return false, err
	}
	if !st.Mode().IsRegular() {
		return false, d.refuse(name, "not a regular file")
	}
	if !d.strict && u != useLock {
		return false, nil
	}
	// First the open file, then its name: one that is replaced meanwhile, which
	// can change what is seen of it, is opened again and not refused.
	var why string
	var useErr error
	if d.strict {
		why, useErr = d.mayUse(f, u)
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
	if useErr != nil {
		return false, useErr
	}
	if why != "" {
		return false, d.refuse(name, why)
	}
	if u == useLock {
		return false, nil // given away only when it is made, so a second name does no harm
	}
	if n, err := links(f); err != nil {
		return false, err
	} else if n == 1 {
		return d.exchanged(f, name)
	}
	// A crash in CreateNew leaves the temporary name as a second one.
	if err := d.clean(name, func(e fs.FileInfo) bool { return os.SameFile(e, st) }); err != nil {
		return false, err
	}
	if n, err := links(f); err != nil {
		return false, err
	} else if n != 1 {
		return false, d.refuse(name, "it has a second name (hard link)")
	}
	return d.exchanged(f, name)
}

// create makes a new file and gives it away at once: the owner of the
// directory reads and can replace the finished file anyway.
func (d *Dir) create(name string, flag int, perm fs.FileMode) (*os.File, error) {
	f, err := d.makeFile(name, flag, perm)
	if err != nil {
		if f != nil {
			_ = f.Close()
			_ = d.root.Remove(name)
		}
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
	return fsutil.WhileInUse(func() error { return d.root.Rename(from, to) })
}

// Link gives the file from the second name to, if to is free. On Windows from
// goes, so that the file never has two names.
func (d *Dir) Link(from, to string) error {
	if err := errors.Join(d.entry(from), d.entry(to)); err != nil {
		return err
	}
	return d.link(from, to)
}

// Remove implements fsutil.FS.
func (d *Dir) Remove(name string) error {
	if err := d.entry(name); err != nil {
		return err
	}
	return fsutil.WhileInUse(func() error { return d.root.Remove(name) })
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
	f, err := d.open(name, os.O_RDONLY, 0, useRead)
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
			err = fsutil.WhileInUse(func() error { return d.root.Remove(e.Name()) })
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}
