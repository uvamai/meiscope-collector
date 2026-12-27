package fsutil

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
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

// TestReserveSizes: a whole one or half of one is a reserve, anything else is
// written again.
func TestReserveSizes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reserve")
	for size, want := range map[int]bool{0: false, ReserveSize/2 - 1: false, ReserveSize / 2: true, ReserveSize - 1: false, ReserveSize: true, ReserveSize + 1: false} {
		if err := os.WriteFile(path, make([]byte, size), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := ReservePresent(OS{}, path); err != nil || got != want {
			t.Errorf("%d bytes: %t, %v", size, got, err)
		}
	}
}

// TestRemoveTemps: only what a crash left of this file goes.
func TestRemoveTemps(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"reserve", ".reserve-1", ".reserve-22", ".other-1", "reserve-1"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := RemoveTemps(OS{}, filepath.Join(dir, "reserve")); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range files {
		names = append(names, f.Name())
	}
	if want := []string{".other-1", "reserve", "reserve-1"}; !slices.Equal(names, want) {
		t.Errorf("%v, want %v", names, want)
	}
	if err := RemoveTemps(OS{}, filepath.Join(dir, "missing", "reserve")); err == nil {
		t.Error("no error for a directory that is not there")
	}
}
