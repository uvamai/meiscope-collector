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

// TestWhileOthersHaveTheFileOpen: replacing and removing wait for a moment and
// give up after a while.
func TestWhileOthersHaveTheFileOpen(t *testing.T) {
	made := func(t *testing.T) string {
		t.Helper()
		at := filepath.Join(t.TempDir(), "a")
		if err := os.WriteFile(at, []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		return at
	}
	for name, do := range map[string]func(at string) error{
		"replace": func(at string) error { return Replace(OS{}, at, []byte("new")) },
		"remove":  func(at string) error { return OS{}.Remove(at) },
	} {
		t.Run(name, func(t *testing.T) {
			at := made(t)
			release := hold(t, at, windows.FILE_SHARE_READ)
			released := make(chan struct{})
			time.AfterFunc(300*time.Millisecond, func() { release(); close(released) })
			start := time.Now()
			err := do(at)
			took := time.Since(start)
			<-released
			if err != nil || took < 250*time.Millisecond {
				t.Errorf("%v after %s", err, took)
			}
		})
	}
	t.Run("all the time", func(t *testing.T) {
		at := made(t)
		release := hold(t, at, windows.FILE_SHARE_READ)
		defer release()
		start := time.Now()
		err := Replace(OS{}, at, []byte("new"))
		if took := time.Since(start); err == nil || took < maxInUse || took > 3*maxInUse {
			t.Errorf("%v after %s", err, took)
		}
		if b, err := ReadFile(at); err != nil || string(b) != "old" {
			t.Errorf("%q, %v", b, err)
		}
	})
}

// TestWhileInUse: these two errors are waited for, others are returned at once.
// It needs no open file: whether one can stop an administrator from reading
// depends on the rights the process uses.
func TestWhileInUse(t *testing.T) {
	for _, c := range []struct {
		err   error
		calls int
	}{
		{windows.ERROR_SHARING_VIOLATION, 3}, {windows.ERROR_ACCESS_DENIED, 3}, {windows.ERROR_FILE_NOT_FOUND, 1},
	} {
		n := 0
		err := WhileInUse(func() error {
			if n++; n == 3 {
				return nil
			}
			return &os.PathError{Op: "open", Path: "a", Err: c.err}
		})
		if n != c.calls || (err == nil) != (c.calls == 3) {
			t.Errorf("%v: %d calls, %v", c.err, n, err)
		}
	}
}

// TestReadFileMissing also looks at a missing directory.
func TestReadFileMissing(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{filepath.Join(dir, "a"), filepath.Join(dir, "b", "a")} {
		if _, err := ReadFile(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: %v", p, err)
		}
	}
}
