//go:build !windows

package vault

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/testpki"
)

// TestReadFileDoesNotWaitForAPipe: opening a pipe that nobody writes to would
// stop every command of the collector.
func TestReadFileDoesNotWaitForAPipe(t *testing.T) {
	p := filepath.Join(t.TempDir(), FileName)
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := ReadFile(p, Env{}); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting for the pipe")
	}
}

// TestAClosedStateDirectory: the service's directory is closed to other users.
// An admin without sudo is told so, not that a setup is damaged, and without a
// vault a value of a file of their own is used as ever.
func TestAClosedStateDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("no directory is closed to root")
	}
	parent := t.TempDir()
	closed := filepath.Join(parent, "state")
	h := newHost(t)
	h.set("api_token", "mine")
	h.must(os.Mkdir(closed, 0o700))
	h.must(os.WriteFile(filepath.Join(closed, FileName), []byte(hashi), 0o600))
	h.must(os.Chmod(closed, 0))
	defer func() { h.must(os.Chmod(closed, 0o700)) }() //nolint:gosec // so that it can be removed
	with := Open(closed, Env{}, &h.file, nil, nil)
	without := Open(closed, Env{}, nil, credential.None{}, nil)
	for what, got := range map[string][2]string{
		"value in the file":    {get(with, "api_token"), "mine"},
		"no value in the file": {get(with, "no_token"), "no access"},
		"no credential file":   {get(without, "api_token"), "no access"},
	} {
		if got[0] != got[1] {
			t.Errorf("%s: %q, want %q", what, got[0], got[1])
		}
	}
	_, err := without.Get(t.Context(), "api_token")
	if err == nil || !strings.Contains(err.Error(), "sudo") || strings.Contains(err.Error(), "damaged") || strings.Contains(err.Error(), "vault use") {
		t.Errorf("%v", err)
	}
	h.mark()
	if got := get(Open(closed, Env{}, &h.file, nil, nil), "api_token"); got != "no access" {
		t.Errorf("marked name: %q", got)
	}
}

// TestOnlyTheAdminMayWriteTheSetup: the setup says where the sign-in secret is
// sent, and the CA who is trusted there.
func TestOnlyTheAdminMayWriteTheSetup(t *testing.T) {
	dir := t.TempDir()
	setup, ca := filepath.Join(dir, "my.json"), filepath.Join(dir, "ca.pem")
	name, _ := json.Marshal(ca)
	h := host{t: t, dir: dir}
	h.must(os.WriteFile(setup, []byte(strings.Replace(hashi, `"role_id"`, `"ca_file":`+string(name)+`,"role_id"`, 1)), 0o600))
	h.must(os.WriteFile(ca, []byte(testpki.PEM(testpki.NewRoot(t, "vault", time.Now()).Cert)), 0o600))
	use := func() error {
		c, err := ReadFile(setup, Env{})
		if err == nil {
			_, err = c.Install(dir, Env{})
		}
		return err
	}
	for _, path := range []string{setup, ca} {
		for mode, refused := range map[os.FileMode]bool{0o600: false, 0o644: false, 0o620: true, 0o602: true, 0o666: true} {
			h.must(os.Chmod(path, mode))
			if err := use(); (err != nil) != refused || refused && !strings.Contains(err.Error(), "chmod go-w "+path) {
				t.Errorf("%s with mode %o: %v", filepath.Base(path), mode, err)
			}
		}
		h.must(os.Chmod(path, 0o600))
		if os.Geteuid() == 0 {
			h.must(os.Chown(path, 4711, 0))
			if err := use(); err == nil || !strings.Contains(err.Error(), "belongs to uid 4711") {
				t.Errorf("%s of another user: %v", filepath.Base(path), err)
			}
			h.must(os.Chown(path, 0, 0))
		}
	}
	if err := use(); err != nil {
		t.Error(err)
	}
}

// countFileReadOnly makes a valid count file with one refusal in a new state
// directory and takes the write right away: the file can be read but not
// written, as one of root after a restore with sudo cp.
func countFileReadOnly(t *testing.T) (dir string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root may write every file: run as a normal user")
	}
	l, _, dir, _ := newFileLimiter(t, true)
	try(t, l, markA, refused)
	if err := os.Chmod(filepath.Join(dir, CountFile), 0o400); err != nil {
		t.Fatal(err)
	}
	return dir
}

// The three steps of the count file, each on its own (Sentinel M1 on #110).
// Steps and expected result per subtest.
func TestCountStoreSteps(t *testing.T) {
	// Lock: the state directory cannot be used. Expected: lock fails, load
	// and save are never reached.
	t.Run("lock", func(t *testing.T) {
		notDir := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(notDir, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := (&fileStore{dir: notDir}).lock(context.Background()); err == nil {
			t.Fatal("locked a state directory that is a file")
		}
	})
	// Load: a file that can be read but not written. Expected: load already
	// reports it as not usable (errWrongOwner), not only save later.
	t.Run("load, read but not written", func(t *testing.T) {
		f := &fileStore{dir: countFileReadOnly(t)}
		unlock, err := f.lock(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		if _, err := f.load(); !errors.Is(err, errWrongOwner) {
			t.Fatalf("load: %v", err)
		}
	})
	// Load: a writable file. Expected: the state that was saved.
	t.Run("load, writable", func(t *testing.T) {
		l, _, dir, _ := newFileLimiter(t, true)
		try(t, l, markA, refused)
		f := &fileStore{dir: dir}
		unlock, err := f.lock(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		if st, err := f.load(); err != nil || st.Refusals != 1 {
			t.Fatalf("load: %+v %v", st, err)
		}
	})
	// Save: the file loses its write right after it was read. Expected:
	// errWrongOwner, and the file is unchanged.
	t.Run("save, read but not written", func(t *testing.T) {
		dir := countFileReadOnly(t)
		before := readCount(t, dir)
		f := &fileStore{dir: dir}
		unlock, err := f.lock(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		if err := f.save(signInState{}); !errors.Is(err, errWrongOwner) {
			t.Fatalf("save: %v", err)
		}
		if after := readCount(t, dir); after != before {
			t.Fatalf("changed: %+v", after)
		}
	})
}

// Steps: a count file that can be read but not written; the service, then a
// command. Expected: the service counts in memory (first try after 20
// minutes) instead of failing every sign-in at count; the command gives the
// file back (written again, writable, 3 refusals just now), after which the
// service uses the file again.
func TestCountFileReadButNotWritten(t *testing.T) {
	dir := countFileReadOnly(t)
	c := newClock()
	svc := &limiter{store: &fileStore{dir: dir}, clock: c, service: true}
	if w := waitFor(t, svc, markA); w != memoryWait {
		t.Fatalf("service: wait %v", w)
	}
	if mem, why := svc.counting(); !mem || !errors.Is(why, errWrongOwner) {
		t.Fatalf("service: memory %v, %v", mem, why)
	}
	var notes []string
	cmd := &limiter{store: &fileStore{dir: dir}, clock: c, note: func(s string) { notes = append(notes, s) }}
	_, err := cmd.begin(context.Background(), markA)
	if !errors.Is(err, ErrSignInWait) || !strings.Contains(err.Error(), "belongs to the service") {
		t.Fatalf("command: %v", err)
	}
	f, err := os.OpenFile(filepath.Join(dir, CountFile), os.O_RDWR, 0) //nolint:gosec // a test directory
	if err != nil {
		t.Fatalf("not writable after the command: %v", err)
	}
	_ = f.Close()
	if st := readCount(t, dir); st.Refusals != capRefusals {
		t.Fatalf("refusals %d", st.Refusals)
	}
	c.add(capGap)
	if w := waitFor(t, svc, markA); w != 0 {
		t.Fatalf("service after the repair: wait %v", w)
	}
	if mem, _ := svc.counting(); mem {
		t.Fatal("service still counts in memory")
	}
}

// Steps: the count file is on a read-only file system (the error as the
// system gives it). Expected: the service counts in memory and says why; a
// command tries nothing and names the fixes, deleting the file among them.
func TestCountFileOnReadOnlyFileSystem(t *testing.T) {
	svc := &limiter{store: &brokenStore{loadErr: &os.PathError{Op: "open", Path: "/state/" + CountFile, Err: syscall.EROFS}}, clock: newClock(), service: true}
	if w := waitFor(t, svc, markA); w != memoryWait {
		t.Fatalf("service: wait %v", w)
	}
	if _, why := svc.counting(); why == nil || !strings.Contains(why.Error(), "read-only") {
		t.Fatalf("service: %v", why)
	}
	cmd := &limiter{store: &brokenStore{loadErr: &os.PathError{Op: "open", Path: "/state/" + CountFile, Err: syscall.EROFS}}, clock: newClock()}
	_, err := cmd.begin(context.Background(), markA)
	if err == nil || !strings.Contains(err.Error(), "nothing was tried") || !strings.Contains(err.Error(), "read-only") || !strings.Contains(err.Error(), "delete the file") {
		t.Fatalf("command: %v", err)
	}
}
