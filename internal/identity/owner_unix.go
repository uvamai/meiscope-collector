//go:build !windows

package identity

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// fileOwner returns the uid owning the file, when the platform reports it.
func fileOwner(st fs.FileInfo) (int, bool) {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return int(s.Uid), true //nolint:gosec // a uid is a uint32 and fits in int on every supported platform (64-bit)
	}
	return 0, false
}

// owner is the user and group the identity files are handed to. A nil owner
// means the files stay with the caller.
type owner struct{ uid, gid int }

// handOverTo returns the owner of the directory root refers to when the
// caller is root and the directory belongs to someone else, and nil
// otherwise. The owner is read from the open directory, not from its path:
// it is the owner of the directory the files are then written into.
//
// The packaged service runs as a dynamic user that owns the state directory
// from its first start (systemd DynamicUser, StateDirectory). "enrol" is run
// as root, and a directory that already belongs to that user is not owned
// again by systemd at the next start: without the hand-over the service could
// not read the identity that was just written, and would fail at every start.
func handOverTo(root *os.Root) (*owner, error) {
	if os.Geteuid() != 0 {
		return nil, nil
	}
	st, err := root.Stat(".")
	if err != nil {
		return nil, err
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok || s.Uid == 0 {
		return nil, nil
	}
	return &owner{uid: int(s.Uid), gid: int(s.Gid)}, nil
}

// take gives the open file to o. It works on the descriptor, never on a
// path: a path in a directory another user owns can be swapped for a hard
// link to a file elsewhere, and root would then change that file's owner.
func (o *owner) take(f *os.File) error {
	if o == nil {
		return nil
	}
	return f.Chown(o.uid, o.gid)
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
