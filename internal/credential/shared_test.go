package credential

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestSetRemovesWhatACrashLeft: such a file holds every value, encrypted.
func TestSetRemovesWhatACrashLeft(t *testing.T) {
	f := newStore(t)
	left := filepath.Join(filepath.Dir(f.Path), "."+filepath.Base(f.Path)+"-CRASH")
	if err := errors.Join(os.WriteFile(left, []byte("x"), 0o600), f.Set("api_token", "one")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(left); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("still there: %v", err)
	}
}

// TestSetRefusesWhatCouldNotBeReadAgain: the file has a limit for reading.
func TestSetRefusesWhatCouldNotBeReadAgain(t *testing.T) {
	f := newStore(t)
	if err := f.Set("api_token", "one"); err != nil {
		t.Fatal(err)
	}
	if err := f.Set("other_token", strings.Repeat("x", 1<<20)); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Errorf("%v", err)
	}
	if refs, err := f.Refs(); err != nil || len(refs) != 1 {
		t.Errorf("%v, %v", refs, err)
	}
}

const envSetter = "TEST_CREDENTIAL_SETTER"

// TestConcurrentSetsKeepEveryValue: two commands at the same time each read
// the file, add their value and write it; without a lock one value is lost.
func TestConcurrentSetsKeepEveryValue(t *testing.T) {
	const processes, values = 4, 8
	if dir := os.Getenv(envSetter); dir != "" {
		who, at, _ := strings.Cut(dir, "@")
		f := FileSource{Path: filepath.Join(at, "credentials.age"), IdentityPath: filepath.Join(at, "identity.txt")}
		for i := range values {
			if err := f.Set(fmt.Sprintf("p%s_%d", who, i), "v"); err != nil {
				t.Fatal(err)
			}
		}
		return
	}
	f := newStore(t)
	var wg sync.WaitGroup
	for p := range processes {
		wg.Go(func() {
			cmd := exec.Command(os.Args[0], "-test.run=^TestConcurrentSetsKeepEveryValue$", "-test.count=1") //nolint:gosec // the test binary itself
			cmd.Env = append(os.Environ(), fmt.Sprintf("%s=%d@%s", envSetter, p, filepath.Dir(f.Path)))
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("process %d: %v: %s", p, err, out)
			}
		})
	}
	wg.Wait()
	if refs, err := f.Refs(); err != nil || len(refs) != processes*values {
		t.Errorf("%d values, want %d (%v)", len(refs), processes*values, err)
	}
}
