package logfile

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
)

func TestOpenContinues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	if err := os.WriteFile(path, []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := Open(path, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("two\n")); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "one\ntwo\n" {
		t.Fatalf("got %q, %v", b, err)
	}
}

func TestRotate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	f, err := Open(path, 10, 3)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{"aaaa\n", "bbbb\n", "cccc\n", "dddd\n", "eeee\n"} {
		if _, err := f.Write([]byte(l)); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	check := map[string]string{
		path:            "eeee\n",
		path + ".1.log": "cccc\ndddd\n",
		path + ".2.log": "aaaa\nbbbb\n",
	}
	for name, want := range check {
		b, err := os.ReadFile(name)
		if err != nil || string(b) != want {
			t.Fatalf("%s: got %q, %v; want %q", name, b, err, want)
		}
	}
}

func TestOldestDropped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	f, err := Open(path, 10, 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{"one\n", "two\n", "three\n", "four\n"} {
		if _, err := f.Write([]byte(l)); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "four\n" {
		t.Fatalf("base got %q", b)
	}
	if b, _ := os.ReadFile(path + ".1.log"); string(b) != "three\n" {
		t.Fatalf(".1.log got %q", b)
	}
	if _, err := os.Stat(path + ".2.log"); !os.IsNotExist(err) {
		t.Fatalf("the oldest file is still there: %v", err)
	}
}

func TestOversizedLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	f, err := Open(path, 10, 2)
	if err != nil {
		t.Fatal(err)
	}
	big := append(bytes.Repeat([]byte("x"), 100), '\n')
	if _, err := f.Write(big); err != nil {
		t.Fatal(err)
	}
	// A following normal line rotates the oversized line into its own file.
	if _, err := f.Write([]byte("next\n")); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "next\n" {
		t.Fatalf("base got %q", b)
	}
	if b, _ := os.ReadFile(path + ".1.log"); !bytes.Equal(b, big) {
		t.Fatalf("the oversized line was not written whole: %q", b)
	}
}

func TestLineNeverSplit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	f, err := Open(path, 20, 3)
	if err != nil {
		t.Fatal(err)
	}
	lines := []string{"one\n", "two\n", "three\n", "four\n", "five\n"}
	for _, l := range lines {
		if _, err := f.Write([]byte(l)); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	names := []string{path, path + ".1.log", path + ".2.log"}
	for _, l := range lines {
		found := 0
		for _, name := range names {
			b, err := os.ReadFile(name)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				t.Fatal(err)
			}
			if bytes.Contains(b, []byte(l)) {
				found++
			}
		}
		if found != 1 {
			t.Fatalf("line %q found in %d files", l, found)
		}
	}
}

func TestConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	f, err := Open(path, 256, 10)
	if err != nil {
		t.Fatal(err)
	}
	const n = 200
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := f.Write([]byte(fmt.Sprintf("line-%03d\n", i))); err != nil {
				t.Errorf("write %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	var names []string
	for i := 0; i < 10; i++ {
		if i == 0 {
			names = append(names, path)
		} else {
			names = append(names, fmt.Sprintf("%s.%d.log", path, i))
		}
	}
	for i := 0; i < n; i++ {
		line := fmt.Sprintf("line-%03d\n", i)
		found := 0
		for _, name := range names {
			b, err := os.ReadFile(name)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				t.Fatal(err)
			}
			if bytes.Contains(b, []byte(line)) {
				found++
			}
		}
		if found != 1 {
			t.Fatalf("line %d found in %d files", i, found)
		}
	}
}

func TestRenameFailureKeepsLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clk := clock.NewFake(start)

	calls := 0
	oldRename := renameFile
	renameFile = func(string, string) error {
		calls++
		return errors.New("rename failed")
	}
	defer func() { renameFile = oldRename }()

	f, err := openFile(path, 10, 2, clk)
	if err != nil {
		t.Fatal(err)
	}
	line := []byte("hello\n")
	// The second write goes over the limit and tries to rename.
	if _, err := f.Write(line); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(line); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("want 1 rename attempt, got %d", calls)
	}
	// Within the minute the rename is not retried.
	if _, err := f.Write(line); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("rename retried within a minute: %d", calls)
	}
	// After a minute it is tried again.
	clk.Advance(time.Minute)
	if _, err := f.Write(line); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("want 2 rename attempts, got %d", calls)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "hello\nhello\nhello\nhello\n" {
		t.Fatalf("a line was lost: got %q, %v", b, err)
	}
}

func TestDiskFull(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	f, err := Open(path, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	oldWrite := writeFile
	writeFile = func(*os.File, []byte) (int, error) { return 0, errors.New("no space left on device") }
	if _, err := f.Write([]byte("x\n")); err == nil {
		t.Fatal("want an error on a full disk")
	}
	writeFile = oldWrite

	if _, err := f.Write([]byte("ok\n")); err != nil {
		t.Fatalf("writing again with room: %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "ok\n" {
		t.Fatalf("got %q", b)
	}
}

func TestFileMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode 0600 is not set on Windows")
	}
	path := filepath.Join(t.TempDir(), "x.log")
	f, err := Open(path, 10, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("world\n")); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{path, path + ".1.log"} {
		fi, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %v, want 0600", name, fi.Mode())
		}
	}
}
