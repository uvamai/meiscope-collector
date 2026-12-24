//go:build !windows

package statedir

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
)

const nonblock = syscall.O_NONBLOCK

type owner struct{ uid, gid int }

func ownerOf(st fs.FileInfo) owner {
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return owner{-1, -1}
	}
	return owner{int(s.Uid), int(s.Gid)}
}

func links(st fs.FileInfo) uint64 {
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0
	}
	return uint64(s.Nlink) //nolint:unconvert // its type differs between the systems
}

func (o owner) take(f *os.File) error { return f.Chown(o.uid, o.gid) }

// onlyRoot reports whether only root can change the entries of a directory.
func onlyRoot(st fs.FileInfo) bool { return ownerOf(st).uid == 0 && st.Mode().Perm()&0o022 == 0 }

func shared(st fs.FileInfo) (give, strict bool) {
	if os.Geteuid() != 0 {
		return false, false
	}
	return ownerOf(st).uid != 0, !onlyRoot(st)
}

// lockFile takes the lock on f if it is free. The kernel gives it back when
// the last descriptor of the open file is closed, also after a crash.
func lockFile(f *os.File, mode Mode) (bool, error) {
	how := syscall.LOCK_EX
	if mode == Shared {
		how = syscall.LOCK_SH
	}
	c, err := f.SyscallConn()
	if err != nil {
		return false, err
	}
	var lerr error
	err = c.Control(func(fd uintptr) {
		for {
			lerr = syscall.Flock(int(fd), how|syscall.LOCK_NB) //nolint:gosec // a descriptor fits in int
			if !errors.Is(lerr, syscall.EINTR) {
				return
			}
		}
	})
	if err = errors.Join(err, lerr); errors.Is(err, syscall.EWOULDBLOCK) {
		return false, nil
	}
	return err == nil, err
}

func syncRoot(root *os.Root) error {
	f, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return f.Sync()
}

type step struct {
	name     string
	fromLink bool
}

func steps(path string, fromLink bool) []step {
	var s []step
	for _, n := range strings.Split(filepath.Clean(path), "/") {
		if n != "" && n != "." {
			s = append(s, step{n, fromLink})
		}
	}
	return s
}

// OpenRoot opens the directory path; with create it makes what is missing,
// with mode 0700, but never through a link.
//
// Root follows a link on the way only where nobody else could have put it:
// the state directory of a systemd dynamic user is a link in /var/lib. From
// the first directory on that another user can change, a link is refused. A
// directory that root makes belongs to root.
func OpenRoot(path string, create bool) (*os.Root, error) {
	if os.Geteuid() != 0 {
		if create {
			if err := fsutil.MkdirAll(fsutil.OS{}, path, 0o700); err != nil {
				return nil, err
			}
		}
		return os.OpenRoot(path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	refuse := func(at, name, why string) error {
		return fmt.Errorf("%s: %w: %s", filepath.Join(at, name), ErrRefused, why)
	}
	at, rest, safe, followed := "/", steps(abs, false), true, 0
	root, err := os.OpenRoot(at)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*os.Root, error) { _ = root.Close(); return nil, err }
	for len(rest) > 0 {
		name := rest[0].name
		here, err := root.Stat(".")
		if err != nil {
			return fail(err)
		}
		// In a directory with the sticky bit, such as /tmp, others can add
		// entries but not change those of root.
		sticky := ownerOf(here).uid == 0 && here.Mode()&fs.ModeSticky != 0
		st, err := root.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) && create && !rest[0].fromLink {
			if err := root.Mkdir(name, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
				return fail(err)
			}
			if err := syncRoot(root); err != nil {
				return fail(err)
			}
			st, err = root.Lstat(name)
		}
		if err != nil {
			return fail(err)
		}
		safe = safe && (onlyRoot(here) || sticky && ownerOf(st).uid == 0)
		if st.Mode()&fs.ModeSymlink != 0 {
			if !safe {
				return fail(refuse(at, name, "it is a link that another user can change"))
			}
			if followed++; followed > 40 {
				return fail(refuse(at, name, "too many links"))
			}
			to, err := root.Readlink(name)
			if err != nil {
				return fail(err)
			}
			if !filepath.IsAbs(to) {
				to = filepath.Join(at, to) // at has no links in it
			}
			_ = root.Close()
			at, rest = "/", append(steps(to, true), rest[1:]...)
			if root, err = os.OpenRoot(at); err != nil {
				return nil, err
			}
			continue
		}
		next, err := root.OpenRoot(name)
		if err != nil {
			return fail(err)
		}
		_ = root.Close()
		root, at = next, filepath.Join(at, name)
		if now, err := root.Stat("."); err != nil {
			return fail(err)
		} else if !os.SameFile(st, now) {
			return fail(refuse(filepath.Dir(at), name, "it was changed while it was opened"))
		}
		rest = rest[1:]
	}
	return root, nil
}
