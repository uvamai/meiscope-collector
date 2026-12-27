//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// errTokenFileChanged is returned by wipe when the path no longer names the
// file that was checked and read: nothing is written or removed.
var errTokenFileChanged = errors.New("the token file was replaced after it was read; nothing was wiped")

// tokenFile is a --token-file that passed the checks. The checked
// handle stays open from the read to the wipe, so its inode cannot be reused
// and the wipe can prove it is writing to the same file.
type tokenFile struct {
	path string
	f    *os.File
	info os.FileInfo
}

// openTokenFile opens path without following a symbolic link and refuses a
// file that is not regular, that group or others can read, or that is owned
// by someone other than the user running enrol (or root).
func openTokenFile(path string) (*tokenFile, error) {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("--token-file %s is a symbolic link: give the path of the file itself", path)
	}
	f, err := openNoFollow(path, os.O_RDONLY)
	if err != nil {
		return nil, fmt.Errorf("read --token-file: %w", err)
	}
	st, err := f.Stat()
	if err == nil {
		err = checkTokenFile(path, st)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &tokenFile{path: path, f: f, info: st}, nil
}

func checkTokenFile(path string, st os.FileInfo) error {
	if !st.Mode().IsRegular() {
		return fmt.Errorf("--token-file %s is not a regular file", path)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("--token-file %s is readable by group or others (mode %04o): the code in it is exposed, so ask for a new one; for the next one run chmod 600 on the file first", path, st.Mode().Perm())
	}
	return checkOwner(path, st)
}

// wipe overwrites the checked file with zeros, syncs, and removes it. It
// reopens the path without following a symbolic link and writes only when the
// new handle is the file that was checked; it removes the path only when the
// path still names that file. A swapped path gets errTokenFileChanged.
func (t *tokenFile) wipe() error {
	w, err := openNoFollow(t.path, os.O_WRONLY)
	if err != nil {
		return err
	}
	st, err := w.Stat()
	if err == nil && !os.SameFile(st, t.info) {
		err = errTokenFileChanged
	}
	if err == nil {
		_, err = w.Write(make([]byte, st.Size()))
	}
	if err == nil {
		err = w.Sync()
	}
	if cerr := w.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	cur, err := os.Lstat(t.path)
	if err != nil {
		return err
	}
	if !os.SameFile(cur, t.info) {
		return errTokenFileChanged
	}
	return os.Remove(t.path)
}

// geteuid is the effective user id (tests replace it).
var geteuid = os.Geteuid

// openNoFollow opens path with O_NOFOLLOW: a symbolic link in the last
// component is an error, never followed. O_NONBLOCK keeps a FIFO swapped in
// at path from blocking the open (read-only waits for a writer, write-only
// for a reader); the callers then refuse it as not regular or not the
// checked file. For a regular file O_NONBLOCK changes nothing.
func openNoFollow(path string, flag int) (*os.File, error) {
	return os.OpenFile(path, flag|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the operator's --token-file; O_NOFOLLOW here and os.SameFile in the callers bind it to the checked file
}

// checkOwner refuses a token file owned by anyone other than the effective
// user or root: another user could otherwise plant or swap the file.
func checkOwner(path string, fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("--token-file %s: cannot read its owner", path)
	}
	if uid := int(st.Uid); uid != 0 && uid != geteuid() {
		return fmt.Errorf("--token-file %s is owned by uid %d, not by the user running enrol (uid %d) or root: ask for a new code and keep it in a file you own", path, uid, geteuid())
	}
	return nil
}
