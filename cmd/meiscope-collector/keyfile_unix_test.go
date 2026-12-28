//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
)

// TestExportedFileIsPrivate: whatever the umask, only its owner can open it. No link
// is written through, and a link does not hide the state directory.
func TestExportedFileIsPrivate(t *testing.T) {
	p := newTwoPlaces(t)
	setUpMode(t, p.dir)
	env, to := p.settings(false, ""), t.TempDir()
	was := syscall.Umask(0)
	defer syscall.Umask(was)
	file := filepath.Join(to, "key")
	if _, err := exportTo(t, env, file); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(file)
	if err != nil || st.Mode() != 0o600 || !isPrivate(st) {
		t.Errorf("%v, %v", st.Mode(), err)
	}
	if n := st.Sys().(*syscall.Stat_t).Nlink; n != 1 { //nolint:forcetypeassert // on every system of the test
		t.Errorf("%d names", n)
	}
	target := filepath.Join(to, "target")
	below := filepath.Join(p.dir, "below")
	if err := os.Mkdir(below, 0o700); err != nil {
		t.Fatal(err)
	}
	for link, at := range map[string]string{"dangling": target, "state": p.dir, "below": below} {
		if err := os.Symlink(at, filepath.Join(to, link)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := exportTo(t, env, filepath.Join(to, "dangling")); err == nil || !strings.Contains(err.Error(), "never overwritten") {
		t.Errorf("a link: %v", err)
	}
	if _, err := os.Lstat(target); err == nil {
		t.Error("the link was followed")
	}
	for _, link := range []string{"state", "below"} {
		if _, err := exportTo(t, env, filepath.Join(to, link, "key")); err == nil || !strings.Contains(err.Error(), "must not be in the state directory") {
			t.Errorf("the state directory through the link %s: %v", link, err)
		}
	}
	env[envStateDir] = filepath.Join(to, "state")
	if _, err := exportTo(t, env, filepath.Join(p.dir, "key")); err == nil || !strings.Contains(err.Error(), "must not be in the state directory") {
		t.Errorf("a state directory that is a link: %v", err)
	}
}

// TestExportWhereNothingIsPrivate: a file system can give every file other rights or
// another owner. The file is looked at while it is empty, and removed.
func TestExportWhereNothingIsPrivate(t *testing.T) {
	was, euid := isPrivate, geteuid
	t.Cleanup(func() { isPrivate, geteuid = was, euid })
	p := newTwoPlaces(t)
	setUpMode(t, p.dir)
	for name, spoil := range map[string]func(){
		"rights": func() {
			isPrivate = func(st os.FileInfo) bool {
				if st.Size() != 0 {
					t.Error("the key is in the file already")
				}
				return false
			}
		},
		"owner": func() { geteuid = func() int { return os.Geteuid() + 1 } },
	} {
		spoil()
		to := t.TempDir()
		if _, err := exportTo(t, p.settings(false, ""), filepath.Join(to, "key")); err == nil || !strings.Contains(err.Error(), "the hostname key was not written: this file system cannot keep the file from other users") {
			t.Errorf("%s: %v", name, err)
		}
		if left := contentsOf(t, to); len(left) != 0 {
			t.Errorf("%s: %d files are left", name, len(left))
		}
		isPrivate, geteuid = was, euid
	}
	at := filepath.Join(t.TempDir(), "open")
	if err := os.WriteFile(at, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0o640, 0o604, 0o620, 0o601} {
		if err := os.Chmod(at, mode); err != nil { //nolint:gosec // the test
			t.Fatal(err)
		}
		if st, err := os.Stat(at); err != nil || isPrivate(st) {
			t.Errorf("%v counts as private, %v", mode, err)
		}
	}
}

// TestExportCannotRemoveItsTemporaryFile: it has the key, so it is told. The directory
// loses its right to write after the file has its name.
func TestExportCannotRemoveItsTemporaryFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may do everything")
	}
	was := newKeyFS
	t.Cleanup(func() { newKeyFS = was })
	p := newTwoPlaces(t)
	key, _ := setUpMode(t, p.dir)
	to := t.TempDir()
	newKeyFS = func(d *keyDir) fsutil.LinkFS { return lockedAfterLink{d, to} }
	_, err := exportTo(t, p.settings(false, ""), filepath.Join(to, "key"))
	if cerr := os.Chmod(to, 0o700); cerr != nil { //nolint:gosec // the test
		t.Fatal(cerr)
	}
	if err == nil || !strings.Contains(err.Error(), "was written, key id "+key.ID()) || !strings.Contains(err.Error(), "a temporary file with the key could not be removed") {
		t.Errorf("%v", err)
	}
	if n := len(contentsOf(t, to)); n != 2 {
		t.Errorf("%d files, so this shows nothing", n)
	}
}

// TestExportFailsAndLeavesItsTemporaryFile: the text does not say that the file was
// written.
func TestExportFailsAndLeavesItsTemporaryFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may do everything")
	}
	was := newKeyFS
	t.Cleanup(func() { newKeyFS = was })
	p := newTwoPlaces(t)
	setUpMode(t, p.dir)
	to := t.TempDir()
	newKeyFS = func(d *keyDir) fsutil.LinkFS {
		return badDisk{keyDir: d, write: syscall.ENOSPC, made: func(fsutil.File) { _ = os.Chmod(to, 0o500) }} //nolint:gosec // the test
	}
	_, err := exportTo(t, p.settings(false, ""), filepath.Join(to, "key"))
	if cerr := os.Chmod(to, 0o700); cerr != nil { //nolint:gosec // the test
		t.Fatal(cerr)
	}
	if err == nil || !strings.Contains(err.Error(), "the hostname key was not written: ") || !strings.Contains(err.Error(), "a temporary file with the key could not be removed") || strings.Contains(err.Error(), "was written") {
		t.Errorf("%v", err)
	}
	if n := len(contentsOf(t, to)); n != 1 {
		t.Errorf("%d files, so this shows nothing", n)
	}
}

// TestExportIntoASocket: a service has the socket of the system log as standard output.
func TestExportIntoASocket(t *testing.T) {
	p := newTwoPlaces(t)
	setUpMode(t, p.dir)
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	ours, theirs := os.NewFile(uintptr(fds[0]), "ours"), os.NewFile(uintptr(fds[1]), "theirs") //nolint:gosec // descriptors
	defer func() { _ = theirs.Close() }()
	if _, err := exportToFile(t, p.settings(false, ""), ours); err == nil || !strings.Contains(err.Error(), "standard output is a socket, which can lead to the system log") {
		t.Errorf("%v", err)
	}
	_ = ours.Close()
	if b := make([]byte, 100); true {
		if n, _ := theirs.Read(b); n != 0 {
			t.Errorf("%d bytes came through", n)
		}
	}
}

type lockedAfterLink struct {
	*keyDir
	dir string
}

func (d lockedAfterLink) Link(from, to string) error {
	err := d.keyDir.Link(from, to)
	if cerr := os.Chmod(d.dir, 0o500); err == nil { //nolint:gosec // the test
		err = cerr
	}
	return err
}
