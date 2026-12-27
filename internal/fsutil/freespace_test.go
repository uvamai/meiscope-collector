package fsutil

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestFreeSpace(t *testing.T) {
	free, total, ok := FreeSpace(t.TempDir())
	if !ok || total == 0 {
		t.Fatalf("free %d, total %d, ok %t", free, total, ok)
	}
}

func TestReserveFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "reserve")
	if err := WriteReserve(OS{}, path); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Size() != ReserveSize {
		t.Fatalf("%v, %d bytes", err, fi.Size())
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if err := RemoveReserve(OS{}, path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the reserve is still there: %v", err)
	}
	if err := RemoveReserve(OS{}, path); err != nil {
		t.Fatalf("removing a missing reserve: %v", err)
	}
}
