package vault

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/statedir"
)

// countStore keeps the count of refused sign-ins.
type countStore interface {
	// lock takes the store for one sign-in. A store that another process
	// keeps for longer than countLockWait cannot be used.
	lock(ctx context.Context) (unlock func(), err error)
	// load returns fs.ErrNotExist when there is no count yet, errCountDamaged,
	// fsutil.ErrUnsupported, or errWrongOwner.
	load() (signInState, error)
	// save writes s and makes it durable before it returns.
	save(s signInState) error
	// takeBack removes a count file that belongs to the wrong user, so
	// that save makes it again for the owner of the state directory.
	takeBack() error
	where() string
}

// errWrongOwner is a count file that the collector may read but not write:
// it belongs to another user than the state directory (a root command made it,
// or a restore with sudo cp), or its rights allow no writing.
var errWrongOwner = errors.New("it belongs to another user than the state directory, or may not be written")

// fileStore is CountFile in the state directory.
type fileStore struct {
	dir string
	d   *statedir.Dir // while locked
}

func (f *fileStore) where() string { return filepath.Join(f.dir, CountFile) }

func (f *fileStore) lock(ctx context.Context) (func(), error) {
	d, err := statedir.Create(f.dir)
	if err != nil {
		return nil, err
	}
	l, err := d.Lock(ctx, countLock, statedir.Exclusive, countLockWait)
	if err != nil {
		_ = d.Close()
		return nil, err
	}
	f.d = d
	return func() {
		_ = l.Unlock()
		_ = d.Close()
		f.d = nil
	}, nil
}

func (f *fileStore) load() (signInState, error) {
	// Opened for writing, although only read here: a file that can be read but
	// not written (root's after a restore with sudo cp, or on a read-only
	// mount) has to be found now, so that the service counts in memory and a
	// root command gives the file back. Found only when count saves, it would
	// block every sign-in with nothing to get out of that.
	file, err := f.d.OpenFile(CountFile, os.O_RDWR, 0)
	switch {
	case errors.Is(err, statedir.ErrRefused) || errors.Is(err, fs.ErrPermission):
		return signInState{}, fmt.Errorf("%w (%w)", errWrongOwner, err)
	case err != nil:
		return signInState{}, err
	}
	defer func() { _ = file.Close() }()
	b, err := io.ReadAll(io.NewSectionReader(file, 0, countSize+1))
	switch {
	case err != nil:
		return signInState{}, err
	case len(b) > countSize:
		return signInState{}, errCountDamaged
	}
	return decodeState(b)
}

func (f *fileStore) save(s signInState) error {
	b := s.encode()
	file, err := f.d.OpenFile(CountFile, os.O_RDWR, 0)
	if errors.Is(err, fs.ErrNotExist) {
		// Complete under another name, synced, then linked to its name:
		// never seen empty, and never in place of another one.
		return fsutil.CreateNew(f.d, CountFile, b)
	}
	if errors.Is(err, statedir.ErrRefused) || errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("%w (%w)", errWrongOwner, err)
	}
	if err != nil {
		return err
	}
	// In place: that needs no free space.
	_, werr := file.WriteAt(b, 0)
	terr := file.Truncate(countSize)
	serr := file.Sync()
	return errors.Join(werr, terr, serr, file.Close())
}

func (f *fileStore) takeBack() error {
	if err := f.d.Remove(CountFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return f.d.SyncDir(".")
}
