//go:build !windows

package credential

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// serviceUser is a user that exists nowhere else; the packaged service gets
// such a number from systemd.
const serviceUser, serviceGroup = 61693, 61694

func needsRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root: run by the root step of the unit job in .github/workflows/pr.yml")
	}
}

// serviceStore is a store in a state directory of the service's user.
func serviceStore(t *testing.T) (FileSource, string) {
	t.Helper()
	needsRoot(t)
	base := t.TempDir()
	dir := filepath.Join(base, "state")
	if err := errors.Join(os.Mkdir(dir, 0o700), os.Chown(dir, serviceUser, serviceGroup)); err != nil {
		t.Fatal(err)
	}
	return FileSource{Path: filepath.Join(dir, "credentials.age"), IdentityPath: filepath.Join(dir, "credentials-key.txt")}, base
}

func owner(t *testing.T, path string) string {
	t.Helper()
	st, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	s := st.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%d:%d %v", s.Uid, s.Gid, st.Mode())
}

// TestRootGivesTheCredentialFilesToTheService: otherwise the service cannot
// read what "sudo ... credential set" stored.
func TestRootGivesTheCredentialFilesToTheService(t *testing.T) {
	f, _ := serviceStore(t)
	if err := errors.Join(InitIdentity(f.IdentityPath), f.Set("api_token", "one"), f.Set("other_token", "two")); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("%d:%d -rw-------", serviceUser, serviceGroup)
	entries, err := os.ReadDir(filepath.Dir(f.Path))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if got := owner(t, filepath.Join(filepath.Dir(f.Path), e.Name())); got != want {
			t.Errorf("%s: %s, want %s", e.Name(), got, want)
		}
	}
	if len(entries) != 3 {
		t.Errorf("%v, want the key, the file and its lock", entries)
	}
	// A file from before this rule is put right by the next change.
	if err := errors.Join(os.Chown(f.Path, 0, 0), f.Set("third_token", "three")); err != nil {
		t.Fatal(err)
	}
	if got := owner(t, f.Path); got != want {
		t.Errorf("after the next change: %s", got)
	}
}

// TestRootDoesNotFollowWhatTheServiceUserPlanted: with each of these in place
// of the credential file or its key, root stops at once, and nothing outside
// the directory is changed, given away or shown.
func TestRootDoesNotFollowWhatTheServiceUserPlanted(t *testing.T) {
	const content = "content of a file elsewhere"
	for name, plant := range map[string]func(victim, at string) error{
		"link":        os.Symlink,
		"second name": os.Link,
		"pipe":        func(_, at string) error { return syscall.Mkfifo(at, 0o600) },
		"directory":   func(_, at string) error { return os.Mkdir(at, 0o700) },
		"foreign file": func(_, at string) error {
			return errors.Join(os.WriteFile(at, []byte("x"), 0o600), os.Chown(at, 4711, 4711))
		},
		"huge file": func(_, at string) error {
			return errors.Join(os.WriteFile(at, nil, 0o600), os.Truncate(at, 1<<40))
		},
	} {
		for _, which := range []string{"credentials.age", "credentials-key.txt", "credentials.lock"} {
			if which == "credentials.lock" && (name == "second name" || name == "huge file") {
				continue // a lock has no content: see package statedir
			}
			t.Run(name+" as "+which, func(t *testing.T) {
				f, base := serviceStore(t)
				if err := errors.Join(InitIdentity(f.IdentityPath), f.Set("api_token", "one")); err != nil {
					t.Fatal(err)
				}
				victim, at := filepath.Join(base, "victim"), filepath.Join(filepath.Dir(f.Path), which)
				if err := errors.Join(os.WriteFile(victim, []byte(content), 0o600), os.RemoveAll(at), plant(victim, at)); err != nil {
					t.Fatal(err)
				}
				done := make(chan error, 2)
				go func() { done <- f.Set("other_token", "two") }()
				if which != "credentials.lock" {
					go func() { _, err := f.Get(context.Background(), "api_token"); done <- err }()
				} else {
					done <- errors.New("not read")
				}
				for range 2 {
					select {
					case err := <-done:
						if err == nil || strings.Contains(err.Error(), content) {
							t.Errorf("%v", err)
						}
					case <-time.After(20 * time.Second):
						t.Fatal("still waiting")
					}
				}
				b, err := os.ReadFile(victim) //nolint:gosec // the test's own file
				if err != nil || string(b) != content {
					t.Errorf("the file elsewhere was changed: %q, %v", b, err)
				}
				if got := owner(t, victim); got != "0:0 -rw-------" {
					t.Errorf("the file elsewhere: %s", got)
				}
			})
		}
	}
}

// TestSetInAPlantedDirectory: the credential file lies in a directory of its
// own below the state directory, and the service's user put a link there.
func TestSetInAPlantedDirectory(t *testing.T) {
	f, base := serviceStore(t)
	victim, link := filepath.Join(base, "victim"), filepath.Join(filepath.Dir(f.Path), "sub")
	if err := errors.Join(os.Mkdir(victim, 0o700), os.Symlink(victim, link)); err != nil {
		t.Fatal(err)
	}
	g := FileSource{Path: filepath.Join(link, "credentials.age"), IdentityPath: filepath.Join(link, "key.txt")}
	if err := InitIdentity(g.IdentityPath); err == nil {
		t.Error("a key was written through the link")
	}
	g.IdentityPath = filepath.Join(base, "key.txt")
	if err := InitIdentity(g.IdentityPath); err != nil {
		t.Fatal(err)
	}
	if err := g.Set("api_token", "one"); err == nil {
		t.Error("a credential was written through the link")
	}
	if entries, err := os.ReadDir(victim); err != nil || len(entries) != 0 {
		t.Errorf("written elsewhere: %v, %v", entries, err)
	}
}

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
