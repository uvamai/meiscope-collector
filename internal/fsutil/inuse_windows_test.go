package fsutil

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// hold opens path as other programs do: nobody can replace it meanwhile.
func hold(t *testing.T, path string, share uint32) (release func()) {
	t.Helper()
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, share, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	return func() { _ = windows.CloseHandle(h) }
}

// TestWhileOthersHaveTheFileOpen: each step waits for a moment and gives up
// after a while.
func TestWhileOthersHaveTheFileOpen(t *testing.T) {
	at := filepath.Join(t.TempDir(), "a")
	for name, do := range map[string]func() error{
		"replace": func() error { return Replace(OS{}, at, []byte("new")) },
		"remove":  func() error { return OS{}.Remove(at) },
		"read":    func() error { _, err := ReadFile(at); return err },
	} {
		if err := os.WriteFile(at, []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		release := hold(t, at, 0)
		time.AfterFunc(300*time.Millisecond, release)
		if err := do(); err != nil {
			t.Errorf("%s, open for a moment: %v", name, err)
		}
	}
	if err := os.WriteFile(at, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	release := hold(t, at, windows.FILE_SHARE_READ)
	defer release()
	start := time.Now()
	err := Replace(OS{}, at, []byte("new"))
	if took := time.Since(start); err == nil || took < maxInUse || took > 3*maxInUse {
		t.Errorf("open all the time: %v after %s", err, took)
	}
	if b, err := ReadFile(at); err != nil || string(b) != "old" {
		t.Errorf("%q, %v", b, err)
	}
	if _, err := ReadFile(at + "x"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	if _, err := ReadFile(filepath.Join(at+"x", "y")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("its directory is missing: %v", err)
	}
}
