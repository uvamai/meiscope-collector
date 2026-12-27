//go:build !windows

package vault

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// openAdmin opens a regular file that only root and the user who runs the
// command can change.
func openAdmin(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // a file the admin names
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err == nil && !st.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", path)
	}
	if err == nil {
		err = onlyAdmin(path, st)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// onlyAdmin refuses a file that somebody other than root or the user who runs
// the command can change.
func onlyAdmin(path string, st fs.FileInfo) error {
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: cannot read its owner", path)
	}
	if uid := int(s.Uid); uid != 0 && uid != os.Geteuid() {
		return fmt.Errorf("%s belongs to uid %d, who could change it: it says where the sign-in secret is sent. Check its content, then run: chown %d %s", path, uid, os.Geteuid(), path)
	}
	if st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s can be changed by group or others (mode %04o): it says where the sign-in secret is sent. Check its content, then run: chmod go-w %s", path, st.Mode().Perm(), path)
	}
	return nil
}
