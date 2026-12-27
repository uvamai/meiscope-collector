//go:build !windows

package buffer

import (
	"errors"
	"os"
	"syscall"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
)

const privateMeans = "it owns the file, the mode is 0600, and the file has one name"

// openPrivate opens a key file that only this user can read and that has no
// other name.
func openPrivate(fsys fsutil.FS, path string) (fsutil.File, error) {
	f, err := fsys.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil {
		st, ok := fi.Sys().(*syscall.Stat_t) // not on the disk of a test
		switch {
		case ok && int(st.Uid) != os.Geteuid():
			err = notPrivate(path, errors.New("it belongs to another user"))
		case ok && st.Nlink != 1:
			err = notPrivate(path, errors.New("it has a second name (hard link)"))
		case fi.Mode() != 0o600:
			err = notPrivate(path, errors.New("its mode is "+fi.Mode().String()))
		}
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
