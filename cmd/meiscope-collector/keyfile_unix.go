//go:build !windows

package main

import (
	"errors"
	"os"
	"syscall"
)

func openDirOfUser(dir, _ string) (*os.Root, error) { return os.OpenRoot(dir) }

// createPrivate makes a new file that only the user who runs this command can open.
// Some file systems give every file the owner and the rights that they were mounted
// with; there it fails, and keyDir.write removes the file.
func createPrivate(root *os.Root, name string) (*os.File, error) {
	f, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err == nil && !isPrivate(st) {
		err = errKeyFileOpen
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

// isPrivate is a variable for tests: a file system without rights needs a mount.
var isPrivate = func(st os.FileInfo) bool {
	owner, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(owner.Uid) == geteuid() && st.Mode().Perm()&0o077 == 0
}

// linkPrivate is a variable for tests, as isPrivate.
var linkPrivate = (*os.Root).Link

// SyncDir implements fsutil.FS.
func (d *keyDir) SyncDir(string) error {
	f, err := d.root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}
