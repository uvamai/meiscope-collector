// Package lockelsewhere lets a test hold a lock of a state directory in another
// process: a second copy of the test program, which does nothing else. The
// order of locks is checked per process, so a test that takes them all itself
// does not meet what two processes meet.
package lockelsewhere

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/statedir"
)

const (
	envDir  = "TEST_LOCK_ELSEWHERE_DIR"
	envName = "TEST_LOCK_ELSEWHERE_NAME"
	envMode = "TEST_LOCK_ELSEWHERE_MODE"
)

// init is the other process.
func init() {
	dir := os.Getenv(envDir)
	if dir == "" {
		return
	}
	mode := statedir.Exclusive
	if os.Getenv(envMode) == "shared" {
		mode = statedir.Shared
	}
	d, err := statedir.Open(dir)
	if err == nil {
		_, err = d.Lock(context.Background(), os.Getenv(envName), mode, 0)
	}
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	fmt.Print("+")
	_, _ = io.Copy(io.Discard, os.Stdin) // until the test ends, however that happens
	os.Exit(0)
}

// Hold takes the lock name of dir in another process and returns when it has
// it. release gives it back; the end of the test does too.
func Hold(t *testing.T, dir, name string, mode statedir.Mode) (release func()) {
	t.Helper()
	release, said := start(t, dir, name, mode)
	if said != "" {
		t.Fatalf("the other process: %s", said)
	}
	return release
}

// Free reports whether another process could take the lock name of dir alone
// right now.
func Free(t *testing.T, dir, name string) bool {
	t.Helper()
	release, said := start(t, dir, name, statedir.Exclusive)
	release()
	if said != "" && !strings.Contains(said, statedir.ErrLocked.Error()) {
		t.Fatalf("the other process: %s", said)
	}
	return said == ""
}

// start returns what the other process said if it does not have the lock.
func start(t *testing.T, dir, name string, mode statedir.Mode) (release func(), said string) {
	t.Helper()
	cmd := exec.Command(os.Args[0]) //nolint:gosec // the test program itself
	how := "exclusive"
	if mode == statedir.Shared {
		how = "shared"
	}
	cmd.Env = append(os.Environ(), envDir+"="+dir, envName+"="+name, envMode+"="+how)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	release = sync.OnceFunc(func() { _ = in.Close(); _ = cmd.Wait() })
	t.Cleanup(release)
	first := make([]byte, 1)
	if _, err := io.ReadFull(out, first); err != nil {
		return release, "it ended without a word: " + err.Error()
	}
	if first[0] == '+' {
		return release, ""
	}
	rest, _ := io.ReadAll(out)
	return release, string(first) + string(rest)
}
