package fsutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// named is a file system on which a new name needs more than SyncDir.
type named struct {
	OS
	done *[]string
	err  error
}

func (n named) Rename(from, to string) error {
	*n.done = append(*n.done, "rename "+filepath.Base(to))
	return n.OS.Rename(from, to)
}

func (n named) SyncDir(string) error { *n.done = append(*n.done, "directory"); return nil }

func (n named) SyncName(path string) error {
	*n.done = append(*n.done, "name "+filepath.Base(path))
	return n.err
}

// TestReplaceSyncsTheName: where the file system has its own way to make a name
// durable, it is used after the rename, and its error is reported.
func TestReplaceSyncsTheName(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x")
	var done []string
	if err := Replace(named{done: &done}, path, []byte("1")); err != nil || !slices.Equal(done, []string{"rename x", "name x"}) {
		t.Fatalf("%v, %v", done, err)
	}
	if err := Replace(named{done: &done, err: os.ErrInvalid}, path, []byte("2")); !errors.Is(err, os.ErrInvalid) {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "2" { //nolint:gosec // a path of the test
		t.Fatalf("%q, %v", b, err)
	}
	done = nil
	if err := CreateNew(named{done: &done}, filepath.Join(filepath.Dir(path), "y"), nil); err != nil || !slices.Equal(done, []string{"name y"}) {
		t.Fatalf("%v, %v", done, err)
	}
}

// TestSyncNameSaysWhatWasDone: a write passes over a name that was not written
// out, SyncName does not. Without a way of its own the directory is synced.
func TestSyncNameSaysWhatWasDone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x")
	var done []string
	not := named{done: &done, err: fmt.Errorf("%w: in use", ErrNotFlushed)}
	if err := Replace(not, path, []byte("1")); err != nil {
		t.Errorf("Replace: %v", err)
	}
	if err := SyncName(not, path); !errors.Is(err, ErrNotFlushed) {
		t.Errorf("SyncName: %v", err)
	}
	if err := SyncName(named{done: &done, err: os.ErrInvalid}, path); !errors.Is(err, os.ErrInvalid) {
		t.Errorf("SyncName: %v", err)
	}
	old := syncDir
	defer func() { syncDir = old }()
	var got string
	syncDir = func(dir string) error { got = dir; return nil }
	if err := SyncName(struct{ FS }{OS{}}, path); err != nil || got != filepath.Dir(path) {
		t.Errorf("%q, %v", got, err)
	}
}
