package fsutil

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/uvamai/meiscope-collector/internal/winsec"
	"github.com/uvamai/meiscope-collector/internal/winsec/winsectest"
)

func TestMain(m *testing.M) {
	winsectest.Main(m, winsectest.Funcs{
		"flush directory": func(a []string) (string, error) { return "", flushDir(a[0]) },
		"sync directory":  func(a []string) (string, error) { return "", OS{}.SyncDir(a[0]) },
		"replace":         func(a []string) (string, error) { return "", Replace(OS{}, a[0], []byte("new")) },
	})
}

// TestFlushOfADirectory: Windows really does it, for the user and for the
// service in its state directory. fsyncDir would not show when it does not.
func TestFlushOfADirectory(t *testing.T) {
	if err := flushDir(t.TempDir()); err != nil {
		t.Error(err)
	}
	base := winsectest.Dir(t)
	outer := filepath.Join(base, "outer")
	state := filepath.Join(outer, "state")
	if err := errors.Join(winsec.MakeDir(outer, winsec.ServiceReads), winsec.MakeDir(state, winsec.ServiceWrites)); err != nil {
		t.Fatal(err)
	}
	r := winsectest.AsService(t, base,
		winsectest.Call{Do: "flush directory", Args: []string{state}},
		winsectest.Call{Do: "replace", Args: []string{filepath.Join(state, "x")}},
		winsectest.Call{Do: "flush directory", Args: []string{outer}},
		winsectest.Call{Do: "sync directory", Args: []string{outer}})
	if r[0].Err != "" || r[1].Err != "" {
		t.Errorf("in its own directory: %q, %q", r[0].Err, r[1].Err)
	}
	if r[2].Err == "" {
		t.Error("a directory that the service only reads was flushed, so this test shows nothing")
	}
	if r[3].Err != "" {
		t.Errorf("a directory that the service cannot flush: %q", r[3].Err)
	}
}

// TestSyncName: what cannot be flushed because of others is no failure of the
// write, and is not waited for. A file that is not there is one.
func TestSyncName(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x")
	if err := (OS{}).SyncName(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("no file: %v", err)
	}
	if err := os.WriteFile(path, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (OS{}).SyncName(path); err != nil {
		t.Error(err)
	}
	release, err := winsectest.Hold(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	start := time.Now()
	if err := (OS{}).SyncName(path); err != nil || time.Since(start) > time.Second {
		t.Errorf("held by others: %v after %s", err, time.Since(start))
	}
	if err := fsyncDir(filepath.Join(filepath.Dir(path), "none")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("no directory: %v", err)
	}
	if err := Possible(windows.ERROR_CRC); err == nil {
		t.Error("an error of the disk is passed over")
	}
}
