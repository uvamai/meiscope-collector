// Winsecmut changes the code for Windows in one place at a time
// and expects a test to fail each time. It runs on Windows, as an
// administrator: winsecmut SHARD OF.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

// green mutations are expected to pass: a second check behind them holds. args
// are those of go test.
var mutations = []struct {
	name     string
	green    bool
	file     string
	args     string
	from, to string
}{
	{"a key file is not judged", false, pw, tb, "if _, ok := fsys.(fsutil.OS); !ok {", "if true {"},
	{"a refused key file is not named as one", false, pw, tb, "return nil, notPrivate(path, err)", "return nil, errors.New(\"refused\")"},
	{"a directory is opened without the right to flush it", false, sy, tf, "windows.GENERIC_WRITE", "windows.GENERIC_READ"},
	{"a directory is not flushed", false, sy, tf, "windows.FlushFileBuffers(h)", "windows.FlushFileBuffers(windows.InvalidHandle)"},
	{"an open file stops the write", false, sy, tf + " " + ts, "windows.ERROR_SHARING_VIOLATION, windows.ERROR_ACCESS_DENIED", "windows.ERROR_ACCESS_DENIED"},
	{"a directory that cannot be flushed stops the write", false, sy, tf, "windows.ERROR_ACCESS_DENIED, ", ""},
	{"every error of a flush is passed over", false, sy, tf, "			return nil\n		}\n	}\n	return err", "			return nil\n		}\n	}\n	return nil"},
	{"the name in the state directory is not checked", false, sw, ts, "func (d *Dir) SyncName(name string) error {\n	if err := d.entry(name); err != nil {\n		return err\n	}\n", "func (d *Dir) SyncName(name string) error {\n"},
	{"all delivered segments are tried", false, st, tb, "failed = true", "failed = false"},
	{"a drive without rights is accepted", false, dw, td, "_, err = OpenRoot(there, ServiceWrites)", "err = nil"},
	{"the disk cannot be detached", true, dw, td, "diskpart(choose, \"detach vdisk\")", "diskpart(choose, \"no such command\")"},
}

const (
	dw = "internal/winsec/directory_windows_test.go"
	td = "-run=TestADriveWithoutRights ./internal/winsec"
	pw = "internal/buffer/private_windows.go"
	st = "internal/buffer/stream.go"
	sy = "internal/fsutil/sync_windows.go"
	sw = "internal/statedir/windows.go"
	tb = "./internal/buffer"
	tf = "./internal/fsutil"
	ts = "./internal/statedir"
)

var failed = regexp.MustCompile(`(?m)^--- FAIL: (\S+)`)

func run() error {
	shard, err := strconv.Atoi(os.Args[1])
	if err != nil {
		return err
	}
	of, err := strconv.Atoi(os.Args[2])
	if err != nil {
		return err
	}
	bad := 0
	for i, m := range mutations {
		b, err := os.ReadFile(m.file)
		if err != nil {
			return err
		}
		text := strings.ReplaceAll(string(b), "\r\n", "\n")
		if n := strings.Count(text, m.from); n != 1 {
			return fmt.Errorf("%s: found %d times", m.name, n)
		}
		if i%of != shard {
			continue
		}
		if err := os.WriteFile(m.file, []byte(strings.Replace(text, m.from, m.to, 1)), 0o600); err != nil { //nolint:gosec // the file named above
			return err
		}
		out, err := exec.Command("go", append([]string{"test", "-count=1", "-timeout=8m", "-vet=off"}, strings.Fields(m.args)...)...).CombinedOutput() //nolint:gosec // from the list above
		if err := os.WriteFile(m.file, b, 0o600); err != nil {                                                                                         //nolint:gosec // as above
			return err
		}
		names := failed.FindAllStringSubmatch(string(out), -1)
		result := "red"
		switch {
		case err == nil:
			result = "green"
		case len(names) == 0:
			result = "no test failed: " + string(out)
		}
		if want := map[bool]string{true: "green", false: "red"}[m.green]; result != want {
			bad++
			result += "  <-- not as expected"
		}
		fmt.Printf("%2d %s: %s %v\n", i+1, m.name, result, names)
	}
	if bad > 0 {
		return fmt.Errorf("%d not as expected", bad)
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
