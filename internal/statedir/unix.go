//go:build !windows

package statedir

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/winsec"
)

const nonblock = syscall.O_NONBLOCK

type owner struct{ uid, gid int }

// posix is what only a POSIX system knows about a directory.
type posix struct {
	owner owner
	// others: more users than its owner and root can change the directory.
	others bool
}

func ownerOf(st fs.FileInfo) owner {
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return owner{-1, -1}
	}
	return owner{int(s.Uid), int(s.Gid)}
}

func plainName(string) bool { return true }

func (d *Dir) link(from, to string) error { return d.root.Link(from, to) }

// links returns how many names the open file has, or errNoNames.
func links(f *os.File) (uint64, error) {
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	n := nameCount(st)
	if n == 0 {
		return 0, errNoNames
	}
	return n, nil
}

// nameCount is 0 when the system does not say it, or no name is left. A test
// replaces it.
var nameCount = func(st fs.FileInfo) uint64 {
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0
	}
	return uint64(s.Nlink) //nolint:unconvert // its type differs between the systems
}

// How long a change time has to be past before it proves anything: longer
// than the steps in which the kernel, and in whole seconds some file systems,
// count it.
const (
	settled       = 20 * time.Millisecond
	settledCoarse = 2 * time.Second
)

// counted is called when the names of a file were counted; for tests.
var counted = func() {}

// exchanged reports whether the entry name may have been replaced while the
// names of the open file f were counted. The count then left the entry out,
// and the one name that remains is elsewhere. Only a file of the one user who
// can change the directory needs no such look: that user has access to it
// anyway.
//
// Each change of the count sets the change time of the file. So nothing was
// added or removed if that time is still the same at the end, and if it was
// not so new at the beginning that a later change could have got the same one.
func (d *Dir) exchanged(f *os.File, name string) (bool, error) {
	before, err := f.Stat()
	if err != nil {
		return false, err
	}
	if !d.others && d.owner.uid != 0 && ownerOf(before).uid == d.owner.uid {
		return false, nil
	}
	wait := settled
	if changed(before).Nanosecond() == 0 {
		wait = settledCoarse
	}
	if age := time.Since(changed(before)); age.Abs() < wait {
		time.Sleep(wait - max(age, 0))
		return true, nil
	}
	if n, err := links(f); err != nil || n != 1 {
		return true, err
	}
	counted()
	// A rename lowers the count before the entry changes. Reading the
	// directory waits until one that has begun is complete.
	here, err := d.root.Open(".")
	if err != nil {
		return false, err
	}
	_, err = here.Readdirnames(1)
	_ = here.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	at, err := d.root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return !os.SameFile(at, before) || !changed(at).Equal(changed(before)), nil
}

// inspect looks at the open directory and sets what Dir says about it.
func (d *Dir) inspect() error {
	st, err := d.root.Stat(".")
	if err != nil {
		return err
	}
	d.owner = ownerOf(st)
	d.give, d.strict = shared(st)
	d.others = st.Mode().Perm()&0o022 != 0
	return nil
}

// mayUse says why the open file must not be used in a strict directory, or
// nothing. The file belongs to the owner of the directory; one that is only
// read may be root's.
func (d *Dir) mayUse(f *os.File, u use) (why string, err error) {
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if o := ownerOf(st); o.uid != d.owner.uid && (u != useRead || o.uid != 0) {
		return fmt.Sprintf("it belongs to uid %d, not to the owner of the directory (uid %d)", o.uid, d.owner.uid), nil
	}
	if u == useWrite && d.owner.uid == 0 {
		return "other users can change the directory", nil
	}
	return "", nil
}

// WhoMade says who can have written the file name, which an administrator sets
// up. Here the user of the service owns such files, so it says nothing.
func (d *Dir) WhoMade(string) (winsec.Maker, error) { return winsec.Administrator, nil }

// makeFile makes a new file with its final owner and rights. With an error it
// returns the file as well if one was made; the caller removes it.
func (d *Dir) makeFile(name string, flag int, perm fs.FileMode) (*os.File, error) {
	f, err := d.root.OpenFile(name, flag, perm)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(perm); err != nil { // whatever the umask is
		return f, err
	}
	if d.give {
		if err := d.owner.take(f); err != nil {
			return f, fmt.Errorf("%w of %s: %w", ErrHandOver, d.root.Name(), err)
		}
	}
	return f, nil
}

// makeDir makes a directory. One cannot be handed over as safely as a file.
func (d *Dir) makeDir(name string, perm fs.FileMode) error {
	if d.strict {
		return d.refuse(name, "the owner of the directory has to make it")
	}
	return d.root.Mkdir(name, perm)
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
		// Others can also give a link of root a second name there, but cannot
		// remove that again, so it shows in the count.
		safe = safe && (onlyRoot(here) || sticky && ownerOf(st).uid == 0 && (st.Mode()&fs.ModeSymlink == 0 || nameCount(st) == 1))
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
