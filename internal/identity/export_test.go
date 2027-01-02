package identity

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"time"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/statedir"
)

// OnRename has every rename that gives an identity file its final name
// followed by a call of after, with the directory handle and that name, until
// the returned function is called. Tests that use it must not run in
// parallel.
func OnRename(after func(root *os.Root, name string)) (restore func()) {
	prev := renameIn
	renameIn = func(s stateFiles, oldname, newname string) error {
		if err := prev(s, oldname, newname); err != nil {
			return err
		}
		after(s.root, newname)
		return nil
	}
	return func() { renameIn = prev }
}

// FailRename has every rename that gives a file its final name fail with the
// error of fail, which gets the directory handle and the temporary name,
// until the returned function is called. Tests that use it must not run in
// parallel.
func FailRename(fail func(root *os.Root, tmp string) error) (restore func()) {
	prev := renameIn
	renameIn = func(s stateFiles, oldname, _ string) error { return fail(s.root, oldname) }
	return func() { renameIn = prev }
}

// FailHandOver has the look for the owner of the state directory fail with
// err, until the returned function is called. Tests that use it must not run
// in parallel.
func FailHandOver(err error) (restore func()) {
	prev := handOver
	handOver = func(*os.Root) (*statedir.Dir, error) { return nil, err }
	return func() { handOver = prev }
}

// HandOverError is the error of the look for the owner of root's directory.
func HandOverError(root *os.Root) error {
	_, err := statedir.New(root)
	return err
}

// OnOpen has Save call f with the directory handle right after it opened the
// state directory, until the returned function is called. Tests that use it
// must not run in parallel.
func OnOpen(f func(root *os.Root)) (restore func()) {
	prev := opened
	opened = func(root *os.Root) {
		prev(root)
		f(root)
	}
	return func() { opened = prev }
}

// OnRead has Load call f with the name of each file before it reads it, until
// the returned function is called. Tests that use it must not run in parallel.
func OnRead(f func(name string)) (restore func()) {
	prev := reading
	reading = f
	return func() { reading = prev }
}

// WriteFiles writes the identity files into dir as Save and Replace do, with
// the content of data by name.
func WriteFiles(dir string, data map[string][]byte) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	files, err := newStateFiles(root)
	if err != nil {
		return err
	}
	return writeFiles(files, data)
}

// NotShared and UsedByOthers are the check for a directory that others use.
var (
	NotShared    = notShared
	UsedByOthers = usedByOthers
)

// NoneInTheWay is the check for a directory in place of an identity file, and
// OwnerOnly the step that makes the state directory 0700.
var (
	NoneInTheWay = noneInTheWay
	OwnerOnly    = ownerOnly
)

// Current is the certificate, the roots and the generation in effect.
func (s *Store) Current() (*tls.Certificate, *x509.CertPool, uint64) { return s.current() }

// SetLockWait sets how long a writer of the identity files waits for another
// one, until the returned function is called. Tests that use it must not run
// in parallel.
func SetLockWait(d time.Duration) (restore func()) {
	prev := lockWait
	lockWait = d
	return func() { lockWait = prev }
}

// OnSync has every name that FlushRenewal and FlushIdentity write out go to f
// instead, until the returned function is called. Tests that use it must not run
// in parallel.
func OnSync(f func(name string) error) (restore func()) {
	prev := syncName
	syncName = func(_ fsutil.FS, name string) error { return f(name) }
	return func() { syncName = prev }
}

// BeforeRename has a call of before, with the final name, in front of every
// rename that gives an identity file that name, until the returned function is
// called. Tests that use it must not run in parallel.
func BeforeRename(before func(name string)) (restore func()) {
	prev := renameIn
	renameIn = func(s stateFiles, oldname, newname string) error {
		before(newname)
		return prev(s, oldname, newname)
	}
	return func() { renameIn = prev }
}

// OnAside has every rename and removal of a replacement (Reservation.Replace,
// Recover) call f first with a text of the step ("rename a b", "remove a"); an
// error of f is the error of that step. Until the returned function is called;
// tests that use it must not run in parallel.
func OnAside(f func(step string) error) (restore func()) {
	prevRename, prevRemove := asideRename, asideRemove
	asideRename = func(d *statedir.Dir, from, to string) error {
		if err := f("rename " + from + " " + to); err != nil {
			return err
		}
		return prevRename(d, from, to)
	}
	asideRemove = func(d *statedir.Dir, name string) error {
		if err := f("remove " + name); err != nil {
			return err
		}
		return prevRemove(d, name)
	}
	return func() { asideRename, asideRemove = prevRename, prevRemove }
}

// FailNamed has the rename that gives a file the final name name fail with
// err, until the returned function is called. Tests that use it must not run
// in parallel.
func FailNamed(name string, err error) (restore func()) {
	prev := renameIn
	renameIn = func(s stateFiles, oldname, newname string) error {
		if newname == name {
			return err
		}
		return prev(s, oldname, newname)
	}
	return func() { renameIn = prev }
}

// FailAfterNamed has the rename that gives a file the final name name happen
// and then fail with err, as a rename whose sync fails, until the returned
// function is called. Tests that use it must not run in parallel.
func FailAfterNamed(name string, err error) (restore func()) {
	prev := renameIn
	renameIn = func(s stateFiles, oldname, newname string) error {
		if e := prev(s, oldname, newname); e != nil || newname != name {
			return e
		}
		return err
	}
	return func() { renameIn = prev }
}
