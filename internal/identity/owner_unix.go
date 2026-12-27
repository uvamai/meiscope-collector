//go:build !windows

package identity

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// DefaultDir is the state directory when MEISCOPE_STATE_DIR is unset.
func DefaultDir() string { return "/var/lib/meiscope-collector" }

// fileOwner returns the uid owning the file, when the platform reports it.
func fileOwner(st fs.FileInfo) (int, bool) {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return int(s.Uid), true //nolint:gosec // a uid is a uint32 and fits in int on every supported platform (64-bit)
	}
	return 0, false
}

// ownerOnly sets the opened directory to mode 0700 through a descriptor on
// it. Root.Chmod needs fchmodat2 or /proc; a container's seccomp profile or
// a host without /proc can refuse both, where fchmod always works. A
// directory that is 0700 already is left alone. One that another user owns
// is only ever narrowed: root does not give that user rights the directory
// did not have. The sticky bit goes too: in a sticky directory root without
// CAP_FOWNER could not rename or remove a file it has handed over.
func ownerOnly(root *os.Root) error {
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return narrow(d)
}

// narrow does the work of ownerOnly on the open directory d.
func narrow(d interface {
	Stat() (fs.FileInfo, error)
	Chmod(mode fs.FileMode) error
},
) error {
	st, err := d.Stat()
	if err != nil {
		return err
	}
	if st.Mode()&(fs.ModePerm|fs.ModeSticky) == 0o700 {
		return nil
	}
	if uid, ok := fileOwner(st); ok && uid != os.Geteuid() && st.Mode().Perm()&0o700 != 0o700 {
		return fmt.Errorf("it belongs to uid %d and has mode %v: that user must set it to 0700", uid, st.Mode().Perm())
	}
	return d.Chmod(0o700)
}
