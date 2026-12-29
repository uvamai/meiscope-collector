package winsec

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// removal removes names from the directory outer, and then outer if it is empty.
func removal(t *testing.T, outer string, names ...string) (reported []string) {
	t.Helper()
	report := func(err error) { reported = append(reported, err.Error()) }
	r, err := OpenRoot(outer, ServiceReads)
	check(t, err)
	for _, name := range names {
		RemoveRoot(r, name, report)
	}
	check(t, r.Close())
	RemoveEmptyDir(outer, report)
	return reported
}

func gone(path string) bool {
	_, err := os.Lstat(path)
	return errors.Is(err, os.ErrNotExist)
}

// TestRemoveForReal: with the real file system everything goes, with the directory
// itself: files, one that is marked as read-only, one that another program reads,
// deep directories and links. What the links lead to stays.
func TestRemoveForReal(t *testing.T) {
	dir := base(t)
	there := filepath.Join(dir, "elsewhere")
	check(t, os.Mkdir(there, 0o700))
	marker := filepath.Join(there, "marker")
	check(t, os.WriteFile(marker, []byte("synthetic"), 0o600))

	outer := filepath.Join(dir, "outer")
	check(t, MakeDir(outer, ServiceReads))
	deep := filepath.Join(outer, "state", "deep", "deeper")
	check(t, os.MkdirAll(deep, 0o700))
	check(t, os.WriteFile(filepath.Join(outer, "settings"), nil, 0o600))
	check(t, os.WriteFile(filepath.Join(deep, "name with spaces.lock"), []byte("x"), 0o600))
	readOnlyFile := filepath.Join(deep, "read-only")
	check(t, os.WriteFile(readOnlyFile, []byte("x"), 0o600))
	p, err := windows.UTF16PtrFromString(readOnlyFile)
	check(t, err)
	check(t, windows.SetFileAttributes(p, windows.FILE_ATTRIBUTE_READONLY))
	junction(t, filepath.Join(outer, "logs"), there)
	junction(t, filepath.Join(deep, "junction"), there)
	check(t, os.Symlink(marker, filepath.Join(deep, "symbolic")))
	reader := hold(t, filepath.Join(deep, "name with spaces.lock"), windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
	defer reader()

	if reported := removal(t, outer, "logs", "settings", "state"); len(reported) > 0 {
		t.Errorf("reported %q", reported)
	}
	if !gone(outer) {
		t.Error("the directory is still there")
	}
	if b, err := os.ReadFile(marker); err != nil || string(b) != "synthetic" { //nolint:gosec // a path of the test
		t.Errorf("what the links lead to was touched: %q, %v", b, err)
	}
}

// TestRemoveNamesWhatStays: a file that another program does not let go is named,
// the rest goes, and the directory stays because it is not empty.
func TestRemoveNamesWhatStays(t *testing.T) {
	outer := filepath.Join(base(t), "outer")
	check(t, MakeDir(outer, ServiceReads))
	state := filepath.Join(outer, "state")
	check(t, os.Mkdir(state, 0o700))
	held, free := filepath.Join(state, "held"), filepath.Join(state, "free")
	check(t, os.WriteFile(held, nil, 0o600))
	check(t, os.WriteFile(free, nil, 0o600))
	release := hold(t, held, windows.FILE_SHARE_READ)
	reported := strings.Join(removal(t, outer, "state"), "\n")
	release()

	if !strings.Contains(reported, held) {
		t.Errorf("the file that stays is not named: %q", reported)
	}
	if gone(held) || !gone(free) {
		t.Errorf("held gone: %v, free gone: %v", gone(held), gone(free))
	}

	// Something that is not ours keeps the directory, without a complaint; neither is
	// there one about a name that is not there.
	if reported := removal(t, outer, "other"); len(reported) > 0 || gone(state) {
		t.Errorf("a directory that is not empty: %q, state gone: %v", reported, gone(state))
	}
}

// hold keeps path open and shares with others only what share says.
func hold(t *testing.T, path string, share uint32) (release func()) {
	t.Helper()
	p, err := windows.UTF16PtrFromString(path)
	check(t, err)
	h, err := windows.CreateFile(p, windows.GENERIC_READ, share, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	check(t, err)
	return func() { _ = windows.CloseHandle(h) }
}
