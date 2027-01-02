//go:build !windows

package fsutil

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// CheckPrivateDir refuses a state directory that somebody other than this
// user (or root) could change: one that is group- or world-writable, or owned
// by another user. Files kept there (the stop, the search position) decide
// what the collector may contact, so nobody else may be able to replace them.
// A link to the directory is followed; the directory it leads to is checked.
func CheckPrivateDir(dir string) error {
	st, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("%w: not a directory", ErrDirNotPrivate)
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: its owner cannot be read", ErrDirNotPrivate)
	}
	if why := dirProblem(st.Mode(), sys.Uid, uint32(os.Geteuid())); why != "" { //nolint:gosec // G115: a user id fits
		return fmt.Errorf("%w: %s", ErrDirNotPrivate, why)
	}
	return nil
}

// dirProblem says why a directory with this mode and owner is not private to
// the user me, or "" when it is.
func dirProblem(mode fs.FileMode, owner, me uint32) string {
	switch {
	case owner != me && owner != 0:
		return "owned by another user"
	case mode.Perm()&0o020 != 0:
		return "writable by its group"
	case mode.Perm()&0o002 != 0:
		return "writable by everyone"
	}
	return ""
}
