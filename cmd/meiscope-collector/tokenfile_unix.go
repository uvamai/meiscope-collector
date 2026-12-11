//go:build !windows

package main

import (
	"fmt"
	"os"
	"syscall"
)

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
