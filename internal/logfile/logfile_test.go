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
	b, err := readFile(path)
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
		path:      "eeee\n",
		f.name(1): "cccc\ndddd\n",
		f.name(2): "aaaa\nbbbb\n",
	}
	for name, want := range check {
		b, err := readFile(name)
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
	if b, _ := readFile(path); string(b) != "four\n" {
		t.Fatalf("base got %q", b)
	}
	if b, _ := readFile(f.name(1)); string(b) != "three\n" {
		t.Fatalf("%s got %q", f.name(1), b)
	}
	if _, err := os.Stat(f.name(2)); !os.IsNotExist(err) {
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
	if b, _ := readFile(path); string(b) != "next\n" {
		t.Fatalf("base got %q", b)
	}
	if b, _ := readFile(f.name(1)); !bytes.Equal(b, big) {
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
	names := []string{path, f.name(1), f.name(2)}
	for _, l := range lines {
		found := 0
		for _, name := range names {
			b, err := readFile(name)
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
			if _, err := fmt.Fprintf(f, "line-%03d\n", i); err != nil {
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
		names = append(names, f.name(i))
	}
	for i := 0; i < n; i++ {
		line := fmt.Sprintf("line-%03d\n", i)
		found := 0
		for _, name := range names {
			b, err := readFile(name)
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
	b, err := readFile(path)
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
	if b, _ := readFile(path); string(b) != "ok\n" {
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
	for _, name := range []string{path, f.name(1)} {
		fi, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %v, want 0600", name, fi.Mode())
		}
	}
}

func TestNames(t *testing.T) {
	f := &File{path: "x.log"}
	for i, want := range map[int]string{0: "x.log", 1: "x.1.log", 2: "x.2.log"} {
		if got := f.name(i); got != want {
			t.Fatalf("name(%d) = %q, want %q", i, got, want)
		}
	}
	if got := f.nameNext(); got != "x.next.log" {
		t.Fatalf("nameNext() = %q, want %q", got, "x.next.log")
	}
	g := &File{path: "x"}
	if got := g.name(1); got != "x.1" {
		t.Fatalf("name(1) without extension = %q, want %q", got, "x.1")
	}
}

func TestOpenFailureNotPermanent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	f, err := Open(path, 7, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("one\n")); err != nil {
		t.Fatal(err)
	}

	calls := 0
	oldOpen := openFileFn
	openFileFn = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		calls++
		if calls <= 2 {
			return nil, errors.New("open failed")
		}
		return oldOpen(name, flag, perm)
	}
	defer func() { openFileFn = oldOpen }()

	// The rotation succeeds but opening the fresh file fails: the write
	// reports the open error, not ErrClosed.
	if _, err := f.Write([]byte("two\n")); err == nil || errors.Is(err, ErrClosed) {
		t.Fatalf("want the open error, got %v", err)
	}
	// The next write tries to open again and reports the open error again.
	if _, err := f.Write([]byte("three\n")); err == nil || errors.Is(err, ErrClosed) {
		t.Fatalf("want the open error, got %v", err)
	}
	// Once opening works again, writing goes on.
	if _, err := f.Write([]byte("four\n")); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if b, _ := readFile(path); string(b) != "four\n" {
		t.Fatalf("base got %q", b)
	}
	if b, _ := readFile(f.name(1)); string(b) != "one\n" {
		t.Fatalf("rotated got %q", b)
	}
}

func TestRotationKeepsOldFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clk := clock.NewFake(start)
	f, err := openFile(path, 10, 3, clk)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, l := range []string{"aaaaa\n", "bbbbb\n", "ccccc\n", "ddddd\n"} {
		if _, err := f.Write([]byte(l)); err != nil {
			t.Fatal(err)
		}
	}

	calls := 0
	oldRename := renameFile
	renameFile = func(string, string) error {
		calls++
		return errors.New("rename failed")
	}
	defer func() { renameFile = oldRename }()

	// Five tries a minute apart; the present file cannot be moved.
	lines := []string{"00000\n", "11111\n", "22222\n", "33333\n", "44444\n"}
	for i := 0; i < 5; i++ {
		if _, err := f.Write([]byte(lines[i])); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		clk.Advance(time.Minute)
	}
	if calls != 5 {
		t.Fatalf("want 5 rename attempts, got %d", calls)
	}
	if b, _ := readFile(f.name(1)); string(b) != "ccccc\n" {
		t.Fatalf("%s changed: %q", f.name(1), b)
	}
	if b, _ := readFile(f.name(2)); string(b) != "bbbbb\n" {
		t.Fatalf("%s changed: %q", f.name(2), b)
	}
}

func TestRotationFailureAtEachRename(t *testing.T) {
	for n := 1; n <= 3; n++ {
		n := n
		t.Run(fmt.Sprintf("rename %d", n), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "x.log")
			start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			clk := clock.NewFake(start)
			f, err := openFile(path, 10, 3, clk)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			for _, l := range []string{"aaaaa\n", "bbbbb\n", "ccccc\n", "ddddd\n"} {
				if _, err := f.Write([]byte(l)); err != nil {
					t.Fatal(err)
				}
			}

			calls := 0
			oldRename := renameFile
			renameFile = func(o, ne string) error {
				calls++
				if calls == n {
					return errors.New("rename failed")
				}
				return oldRename(o, ne)
			}
			defer func() { renameFile = oldRename }()

			if _, err := f.Write([]byte("eeeee\n")); err != nil {
				t.Fatalf("a failed rename must not fail the write: %v", err)
			}

			// No line is lost apart from the oldest ("bbbbb").
			all := joined(f)
			for _, l := range []string{"ccccc", "ddddd", "eeeee"} {
				if got := bytes.Count(all, []byte(l)); got != 1 {
					t.Fatalf("line %q found %d times, want 1", l, got)
				}
			}
			if got := bytes.Count(all, []byte("bbbbb")); got > 1 {
				t.Fatalf("oldest line duplicated: %d", got)
			}
			if got := bytes.Count(all, []byte("aaaaa")); got != 0 {
				t.Fatalf("line dropped during setup reappeared: %d", got)
			}
		})
	}
}

// TestSameRenameFailsAgain: one older file cannot be moved, try after try. Only
// the oldest file goes, once, and everything is in its place when it can be
// moved again.
func TestSameRenameFailsAgain(t *testing.T) {
	const keep = 5
	for stuck := 0; stuck < keep-1; stuck++ {
		t.Run(fmt.Sprintf("file %d", stuck), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "x.log")
			clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
			f, err := openFile(path, 6, keep, clk)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			write := func(l string) {
				t.Helper()
				if _, err := f.Write([]byte(l + "\n")); err != nil {
					t.Fatal(err)
				}
			}
			for _, l := range []string{"file4", "file3", "file2", "file1", "file0"} {
				write(l)
			}

			from := f.name(stuck)
			if stuck == 0 {
				from = f.nameNext()
			}
			renameFile = func(o, n string) error {
				if o == from {
					return errors.New("in use")
				}
				return os.Rename(o, n)
			}
			defer func() { renameFile = os.Rename }()
			for i := range 6 {
				write(fmt.Sprintf("new-%d", i))
				clk.Advance(time.Minute)
			}
			for _, l := range []string{"file3", "file2", "file1", "file0", "new-0", "new-5"} {
				if n := bytes.Count(joined(f), []byte(l)); n != 1 {
					t.Errorf("%s found %d times, want 1", l, n)
				}
			}

			// A new start works although the file is still stuck.
			g, err := openFile(path, 6, keep, clk)
			if err != nil {
				t.Fatalf("opening with a file that cannot be moved: %v", err)
			}
			_ = g.Close()

			renameFile = os.Rename
			write("after")
			if _, err := os.Stat(f.nameNext()); !os.IsNotExist(err) {
				t.Errorf("the pending file is still there: %v", err)
			}
			if b, _ := readFile(path); string(b) != "after\n" {
				t.Errorf("the present file holds %q", b)
			}
		})
	}
}

func TestWriteAfterClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	f, err := Open(path, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.Write([]byte("x\n")); !errors.Is(err, ErrClosed) {
		t.Fatalf("got %v, want ErrClosed", err)
	}
	if b, _ := readFile(path); len(b) != 0 {
		t.Fatalf("written after Close: %q", b)
	}
}

// TestOpenAfterHalfLine: a crash left half a line at the end of the file.
func TestOpenAfterHalfLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	if err := os.WriteFile(path, []byte("one\nhal"), 0o600); err != nil {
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
	if b, _ := readFile(path); string(b) != "one\nhal\ntwo\n" {
		t.Fatalf("got %q", b)
	}
}

func TestOpenFinishesPending(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	if err := os.WriteFile(pending(path), []byte("pending\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("base\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rotated(path, 1), []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	f, err := Open(path, 0, 3)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := readFile(f.name(1)); string(b) != "pending\n" {
		t.Fatalf("pending file not promoted: %q", b)
	}
	if b, _ := readFile(f.name(2)); string(b) != "one\n" {
		t.Fatalf("old file not shifted: %q", b)
	}
	if _, err := f.Write([]byte("more\n")); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if b, _ := readFile(path); string(b) != "base\nmore\n" {
		t.Fatalf("base got %q", b)
	}
}

func TestPartialLineSeparated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	f, err := Open(path, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	oldWrite := writeFile
	writeFile = func(fl *os.File, p []byte) (int, error) {
		// Write the first half, then fail as if the disk is full.
		n, _ := fl.Write(p[:len(p)/2])
		return n, errors.New("no space left on device")
	}
	if _, err := f.Write([]byte("abcdef\n")); err == nil {
		t.Fatal("want an error on a half write")
	}
	writeFile = oldWrite

	if _, err := f.Write([]byte("next\n")); err != nil {
		t.Fatal(err)
	}
	if b, _ := readFile(path); string(b) != "abc\nnext\n" {
		t.Fatalf("got %q, want the next line on its own line", b)
	}
}

func TestMayRotateClockSetBack(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clk := clock.NewFake(start)
	f := &File{clock: clk}
	if !f.mayRotate() {
		t.Fatal("no failed rotation yet: must rotate")
	}
	f.lastTry = start
	if f.mayRotate() {
		t.Fatal("just failed: must wait")
	}
	clk.Advance(time.Minute - time.Nanosecond)
	if f.mayRotate() {
		t.Fatal("still within the minute: must wait")
	}
	clk.Advance(time.Nanosecond)
	if !f.mayRotate() {
		t.Fatal("a minute passed: must rotate")
	}
	clk.Advance(-2 * time.Minute)
	if !f.mayRotate() {
		t.Fatal("a clock set back must end the wait")
	}
}

// joined concatenates every file of the rotation, for checking that no line
// was lost.
func joined(f *File) []byte {
	var b []byte
	for _, name := range []string{f.path, f.nameNext(), f.name(1), f.name(2), f.name(3), f.name(4)} {
		x, err := readFile(name)
		if err == nil {
			b = append(b, x...)
		}
	}
	return b
}

// rotated returns the path of the i-th rotated file of path.
func rotated(path string, i int) string {
	ext := filepath.Ext(path)
	if ext == "" {
		return fmt.Sprintf("%s.%d", path, i)
	}
	return fmt.Sprintf("%s.%d%s", path[:len(path)-len(ext)], i, ext)
}

// pending returns the name path is renamed to during a rotation.
func pending(path string) string {
	ext := filepath.Ext(path)
	if ext == "" {
		return path + ".next"
	}
	return path[:len(path)-len(ext)] + ".next" + ext
}

func readFile(name string) ([]byte, error) {
	return os.ReadFile(name) //nolint:gosec // a file of the test
}

// TestWriteGetsNewline: a write without a line end gets one before the next
// write, so three writes give three lines.
func TestWriteGetsNewline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	f, err := Open(path, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{"a", "b", "c"} {
		if _, err := f.Write([]byte(l)); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if b, _ := readFile(path); string(b) != "a\nb\nc" {
		t.Fatalf("got %q, want three lines", b)
	}
}

// TestRotationError: RotationError reports the error of the last failed
// rotation, also a failure to finish a waiting file in Open, and is nil after
// a rotation that worked.
func TestRotationError(t *testing.T) {
	t.Run("rotation", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "x.log")
		clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
		f, err := openFile(path, 10, 2, clk)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.Write([]byte("aaaaa\n")); err != nil {
			t.Fatal(err)
		}

		want := errors.New("rename failed")
		fail := true
		oldRename := renameFile
		renameFile = func(o, n string) error {
			if fail {
				return want
			}
			return oldRename(o, n)
		}
		defer func() { renameFile = oldRename }()

		if _, err := f.Write([]byte("bbbbb\n")); err != nil {
			t.Fatal(err)
		}
		if !errors.Is(f.RotationError(), want) {
			t.Fatalf("RotationError() = %v, want %v", f.RotationError(), want)
		}

		fail = false
		clk.Advance(time.Minute)
		if _, err := f.Write([]byte("ccccc\n")); err != nil {
			t.Fatal(err)
		}
		if err := f.RotationError(); err != nil {
			t.Fatalf("RotationError() = %v, want nil", err)
		}
	})

	t.Run("open pending", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "x.log")
		if err := os.WriteFile(pending(path), []byte("pending\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(rotated(path, 1), []byte("one\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		want := errors.New("in use")
		oldRename := renameFile
		renameFile = func(string, string) error { return want }
		defer func() { renameFile = oldRename }()

		f, err := Open(path, 0, 3)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if !errors.Is(f.RotationError(), want) {
			t.Fatalf("RotationError() = %v, want %v", f.RotationError(), want)
		}
	})
}

// TestExtraNewlineFailure: when the extra line end cannot be written, the
// write reports the error and the next line is still not joined.
func TestExtraNewlineFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	f, err := Open(path, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}

	oldWrite := writeFile
	writeFile = func(*os.File, []byte) (int, error) { return 0, errors.New("no space left on device") }
	if _, err := f.Write([]byte("b")); err == nil {
		t.Fatal("want an error when the extra newline cannot be written")
	}
	writeFile = oldWrite

	if _, err := f.Write([]byte("c")); err != nil {
		t.Fatal(err)
	}
	if b, _ := readFile(path); string(b) != "a\nc" {
		t.Fatalf("got %q, want a newline before c", b)
	}
}

// TestPresentFileClosedBeforeRename: the present file is closed before it is
// renamed, so a write to the old handle fails with os.ErrClosed.
func TestPresentFileClosedBeforeRename(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	f, err := Open(path, 10, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write([]byte("aaaaa\n")); err != nil {
		t.Fatal(err)
	}

	old := f.f
	renamed := false
	oldRename := renameFile
	renameFile = func(o, n string) error {
		if _, err := old.Write([]byte("x")); !errors.Is(err, os.ErrClosed) {
			t.Errorf("the present file is not closed before the rename: %v", err)
		}
		renamed = true
		return oldRename(o, n)
	}
	defer func() { renameFile = oldRename }()

	if _, err := f.Write([]byte("bbbbb\n")); err != nil {
		t.Fatal(err)
	}
	if !renamed {
		t.Fatal("the rename was not called")
	}
}

// TestKeepOne: with keep of 1 only the present file remains, no other file is
// left behind.
func TestKeepOne(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	f, err := Open(path, 10, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, l := range []string{"aaaaa\n", "bbbbb\n", "ccccc\n"} {
		if _, err := f.Write([]byte(l)); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if b, _ := readFile(path); string(b) != "ccccc\n" {
		t.Fatalf("base got %q", b)
	}
	for _, n := range []string{f.nameNext(), f.name(1)} {
		if _, err := os.Stat(n); !os.IsNotExist(err) {
			t.Fatalf("%s is still there: %v", n, err)
		}
	}
}

// TestSizeCountsWritten: the size counts what was really written, including
// the extra line end.
func TestSizeCountsWritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	f, err := Open(path, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	if f.size != 1 {
		t.Fatalf("size = %d, want 1", f.size)
	}
	if _, err := f.Write([]byte("b")); err != nil {
		t.Fatal(err)
	}
	if f.size != 3 {
		t.Fatalf("size = %d, want 3 (a, the extra newline, b)", f.size)
	}
	if b, _ := readFile(path); string(b) != "a\nb" {
		t.Fatalf("got %q", b)
	}
}

// TestOversizedFirstLineDoesNotRotate: a line longer than the limit as the
// first line does not rotate an empty file.
func TestOversizedFirstLineDoesNotRotate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	f, err := Open(path, 10, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	big := bytes.Repeat([]byte("x"), 100)
	if _, err := f.Write(big); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if b, _ := readFile(path); !bytes.Equal(b, big) {
		t.Fatalf("base got %q, want the big line", b)
	}
	if _, err := os.Stat(f.name(1)); !os.IsNotExist(err) {
		t.Fatalf("rotated file exists: %v", err)
	}
}

// TestHeldRotatedFile holds an older file open while the log rotates several
// times. On Windows a held file cannot be renamed, on Linux it can; no line is
// lost in either case, and after closing it the rotation works again.
func TestHeldRotatedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	f, err := openFile(path, 6, 5, clk)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	write := func(l string) {
		t.Helper()
		if _, err := f.Write([]byte(l + "\n")); err != nil {
			t.Fatal(err)
		}
	}

	// One rotation, so that x.1.log exists.
	write("aaaaa")
	write("bbbbb")

	held, err := os.Open(f.name(1))
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()

	for _, l := range []string{"ccccc", "ddddd", "eeeee", "fffff"} {
		clk.Advance(time.Minute)
		write(l)
	}
	for _, l := range []string{"bbbbb", "ccccc", "ddddd", "eeeee", "fffff"} {
		if n := bytes.Count(joined(f), []byte(l)); n != 1 {
			t.Errorf("%s found %d times, want 1", l, n)
		}
	}

	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Minute)
	write("ggggg")
	if b, _ := readFile(path); string(b) != "ggggg\n" {
		t.Errorf("the present file holds %q", b)
	}
	if _, err := os.Stat(f.nameNext()); !os.IsNotExist(err) {
		t.Errorf("a pending file is still there: %v", err)
	}
}
