//go:build !windows

package identity

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// fileOwner returns the uid owning the file, when the platform reports it.
func fileOwner(st fs.FileInfo) (int, bool) {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return int(s.Uid), true //nolint:gosec // a uid is a uint32 and fits in int on every supported platform (64-bit)
	}
	return 0, false
}

// handOver gives the files names in dir to the user who owns dir, when the
// caller is root and dir belongs to someone else.
//
// The packaged service runs as a dynamic user that owns the state directory
// from its first start (systemd DynamicUser, StateDirectory). "enrol" is run
// as root, and a directory that already belongs to that user is not owned
// again by systemd at the next start: without this the service could not
// read the identity that was just written, and would fail at every start.
// Lchown never follows a symbolic link, so a link planted in the directory
// is not a way to change the owner of another file.
func handOver(dir string, names []string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	st, err := os.Stat(dir)
	if err != nil {
		return err
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok || s.Uid == 0 {
		return nil
	}
	for _, name := range names {
		if err := os.Lchown(filepath.Join(dir, name), int(s.Uid), int(s.Gid)); err != nil {
			return fmt.Errorf("hand %s to the owner of %s: %w", name, dir, err)
		}
	}
	return nil
}
