package main

import (
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
)

// The errors for a file that a person names for the hostname key.
var (
	errKeyFileExists  = plain("there is a file or directory with this name already, and it is never overwritten")
	errKeyFileInState = plain("the file must not be in the state directory of the collector: the key would stay there readable, and go into its backups")
	errKeyFileIsDir   = plain("this is the name of a directory: add the name of the file")
	errKeyFileLink    = plain("this file system has no second names for files, which are needed to write the file whole or not at all: use a directory on another one")
	errKeyFileOpen    = plain("this file system cannot keep the file from other users")
)

// keyDir is the directory of a file that gets the hostname key. It is opened once,
// so a part of its path that is replaced later changes nothing. It is what
// fsutil.CreateNew needs; the other methods of fsutil.FS are not for it.
type keyDir struct {
	fsutil.OS
	root   *os.Root
	name   string // of the file
	linked bool   // the file has its name
}

// openKeyDir opens the directory of the file path, which must not be in the
// directory state.
func openKeyDir(path, state string) (*keyDir, error) {
	if os.IsPathSeparator(path[len(path)-1]) {
		return nil, errKeyFileIsDir
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	dir, name := filepath.Split(path)
	root, err := openDirOfUser(filepath.Clean(dir), name)
	if err != nil {
		return nil, err
	}
	d := &keyDir{root: root, name: name}
	in, err := below(filepath.Clean(dir), state)
	if err == nil && in {
		err = errKeyFileInState
	}
	if err != nil {
		_ = d.close()
		return nil, err
	}
	return d, nil
}

func (d *keyDir) close() error { return d.root.Close() }

// below reports whether dir is the directory top, or in it. It compares the
// directories and not their names.
func below(dir, top string) (bool, error) {
	at, err := os.Stat(top)
	if err != nil {
		return false, err
	}
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		return false, err
	}
	for {
		st, err := os.Stat(dir)
		if err != nil {
			return false, err
		}
		if os.SameFile(st, at) {
			return true, nil
		}
		if dir == filepath.Dir(dir) {
			return false, nil
		}
		dir = filepath.Dir(dir)
	}
}

// newKeyFS is what write uses. A variable for tests of a disk that fails.
var newKeyFS = func(d *keyDir) fsutil.LinkFS { return d }

// write makes the file with content, readable for the user who runs this command
// only (on Windows also for administrators), or not at all. After
// fsutil.ErrNotSynced and errKeyLeft it is there.
func (d *keyDir) write(content string) error {
	// A run that was killed can have left the key there.
	if err := d.removeTemps(); err != nil {
		return err
	}
	err := fsutil.CreateNew(newKeyFS(d), d.name, []byte(content))
	switch {
	case errors.Is(err, fs.ErrExist) && !d.linked:
		return errKeyFileExists
	case err != nil && d.linked:
		err = errors.Join(fsutil.ErrNotSynced, err)
	}
	if lerr := d.removeTemps(); lerr != nil {
		return errors.Join(errKeyLeft, err, lerr)
	}
	return err
}

// errKeyLeft means that a temporary file with the key could not be removed.
var errKeyLeft = plain("a temporary file with the key could not be removed: delete the file whose name begins with a dot and has \".meiscope-key-\" in it")

func (d *keyDir) tempPrefix() string { return "." + d.name + ".meiscope-key-" }

func (d *keyDir) removeTemps() error {
	files, err := d.ReadDir(".")
	if err != nil {
		return err
	}
	var errs []error
	for _, f := range files {
		if strings.HasPrefix(f.Name(), d.tempPrefix()) && f.Type().IsRegular() {
			errs = append(errs, d.Remove(f.Name()))
		}
	}
	return errors.Join(errs...)
}

// ReadDir implements fsutil.FS.
func (d *keyDir) ReadDir(string) ([]fs.DirEntry, error) {
	f, err := d.root.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return f.ReadDir(-1)
}

// CreateTemp implements fsutil.FS. The rights of the open file are looked at before
// anything is written to it. Its name is not one that a file of the user can have:
// removeTemps removes what has it.
func (d *keyDir) CreateTemp(string, string) (fsutil.File, string, error) {
	name := d.tempPrefix() + rand.Text()
	f, err := createPrivate(d.root, name)
	if err != nil {
		return nil, "", err
	}
	return f, name, nil
}

// Remove implements fsutil.FS. A file that is gone already, by an export of another
// collector, is no error.
func (d *keyDir) Remove(name string) error {
	err := fsutil.WhileInUse(func() error { return d.root.Remove(name) })
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// Link implements fsutil.LinkFS.
func (d *keyDir) Link(from, to string) error {
	err := fsutil.WhileInUse(func() error { return linkPrivate(d.root, from, to) })
	d.linked = err == nil
	if errors.Is(err, fs.ErrPermission) || errors.Is(err, errors.ErrUnsupported) {
		return errors.Join(errKeyFileLink, err) // the temporary file could be made here
	}
	return err
}
