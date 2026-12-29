package statedir

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
)

var (
	// ErrLocked is returned when another process keeps a lock for too long.
	ErrLocked = errors.New("in use by another process")
	// ErrOrder is returned for a lock that is taken in the wrong order. It is
	// a fault of the program, not of the machine.
	ErrOrder = errors.New("taken in the wrong order")
)

// The locks of the state directory, in the order in which they are taken. Two
// processes that take them in different orders would wait for each other. The
// last two are never held together. The collector never removes a lock file.
//
// The order holds for the process, not for one goroutine. So a process that
// keeps DataLock while it runs, as a service does, takes PrivacyLock before
// that or not at all. If it needs PrivacyLock again, it gives DataLock back
// first. The service never takes CredentialsLock or AdaptersLock: while it held
// one, a renewal of its certificate could not take IdentityLock.
//
// The order is checked between the locks of one directory only. A setting can
// put a file and its lock elsewhere, for example the credential file. Two
// processes that take such locks in different orders wait for each other until
// LockWait is over; then one of them is refused.
const (
	PrivacyLock     = "privacy.lock"  // in which form observations are sent
	DataLock        = "data.lock"     // what is read and not yet delivered: buffer and cursors
	IdentityLock    = "identity.lock" // the files of the identity
	CredentialsLock = "credentials.lock"
	AdaptersLock    = "adapters.lock"
)

// LockWait is how long a command waits for a lock. It is a variable so a
// slow runner can raise it (a test does, from an environment value); the
// default is what a command should wait before it gives up and is refused.
var LockWait = 10 * time.Second

var lockOrder = []string{PrivacyLock, DataLock, IdentityLock, CredentialsLock, AdaptersLock}

// LockFiles returns the names of the locks in their order.
func LockFiles() []string { return slices.Clone(lockOrder) }

// held are the locks in lockOrder that this process has.
var held struct {
	sync.Mutex
	locks []*Lock
}

// inOrder checks that the lock with this rank may be taken now in dir. A lock
// without a place in the order, rank -1, always may. It counts what the whole
// process holds, whichever goroutine took it.
func inOrder(dir fs.FileInfo, rank int) error {
	if rank < 0 {
		return nil
	}
	held.Lock()
	defer held.Unlock()
	for _, l := range held.locks {
		alone := lockOrder[l.rank] == CredentialsLock && lockOrder[rank] == AdaptersLock
		if (l.rank > rank || alone) && os.SameFile(l.dir, dir) {
			return fmt.Errorf("%w: this process holds %s", ErrOrder, lockOrder[l.rank])
		}
	}
	return nil
}

func remember(l *Lock) {
	if l.rank < 0 {
		return
	}
	held.Lock()
	defer held.Unlock()
	held.locks = append(held.locks, l)
}

func forget(l *Lock) {
	held.Lock()
	defer held.Unlock()
	held.locks = slices.DeleteFunc(held.locks, func(h *Lock) bool { return h == l })
}

// Mode says who may hold a lock at the same time.
type Mode int

// Exclusive is for one holder, Shared for any number of them.
const (
	Exclusive Mode = iota
	Shared
)

// Lock is a held lock. It ends with Unlock or with the process, however that
// ends.
type Lock struct {
	f    *os.File
	dir  fs.FileInfo
	rank int
}

// Unlock gives the lock back. The file stays: a lock that is removed while
// somebody waits for it protects nothing.
func (l *Lock) Unlock() error {
	forget(l)
	return l.f.Close()
}

const lockPoll = 50 * time.Millisecond

// Lock takes the lock whose file is name and makes the file if it is missing.
// It waits at most for wait, then returns ErrLocked; with 0 it does not wait.
// It returns ErrOrder, without waiting, when this process already holds a lock
// of the directory that comes later in the order.
func (d *Dir) Lock(ctx context.Context, name string, mode Mode, wait time.Duration) (*Lock, error) {
	dir, err := d.root.Stat(".")
	if err != nil {
		return nil, err
	}
	rank := slices.Index(lockOrder, name)
	if err := inOrder(dir, rank); err != nil {
		return nil, fmt.Errorf("lock %s: %w", d.path(name), err)
	}
	end := time.Now().Add(wait)
	for {
		l, err := d.tryLock(name, mode)
		if l != nil {
			l.dir, l.rank = dir, rank
			remember(l)
			return l, nil
		}
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !time.Now().Before(end) {
			return nil, fmt.Errorf("%s: %w (waited %s)", d.path(name), ErrLocked, wait)
		}
		select {
		case <-ctx.Done():
		case <-time.After(lockPoll):
		}
	}
}

// tryLock returns nil and no error when somebody else has the lock.
func (d *Dir) tryLock(name string, mode Mode) (*Lock, error) {
	f, err := d.openLock(name)
	if err != nil {
		return nil, fmt.Errorf("lock: %w", err)
	}
	ok, err := lockFile(f, mode)
	if ok {
		// The name may have been given to another file since it was opened;
		// others would then lock that one.
		again, cerr := d.check(f, name, useLock)
		if cerr == nil && !again {
			if d.give {
				_ = d.Clean(name) // what a crash left; nothing depends on it
			}
			return &Lock{f: f}, nil
		}
		err = cerr
	}
	_ = f.Close()
	if err != nil {
		return nil, fmt.Errorf("lock %s: %w", d.path(name), err)
	}
	return nil, nil
}

func (d *Dir) openLock(name string) (*os.File, error) {
	var last error
	for range 10 {
		f, err := d.open(name, os.O_RDWR, 0, useLock)
		if errors.Is(err, fs.ErrPermission) {
			return nil, fmt.Errorf("%w. If the file belongs to another user, remove the file while no collector process runs, then start the collector again", err)
		}
		if errors.Is(err, ErrRefused) {
			return nil, fmt.Errorf("%w. To repair this, remove the file while no collector process runs, then start the collector again", err)
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return f, err
		}
		if d.give {
			// Never there with the wrong owner, not even for a moment.
			err = fsutil.CreateNew(d, name, nil)
		} else if f, err = d.create(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600); err == nil {
			return f, nil
		}
		// Another process may have made the lock and cleaned up in between.
		if err != nil && !errors.Is(err, fs.ErrExist) && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		last = err
	}
	return nil, fmt.Errorf("%w (%w)", d.refuse(name, "it is a link that leads nowhere, or it keeps changing"), last)
}
