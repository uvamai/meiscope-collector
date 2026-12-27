//go:build !windows

package statedir

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestReadFileAsRoot: in a directory of the service's user, root reads only a
// plain file of that user or of its own, and never waits.
func TestReadFileAsRoot(t *testing.T) {
	_, dir := serviceDir(t)
	base := filepath.Dir(dir)
	at, victim, admin := filepath.Join(dir, "x"), filepath.Join(base, "victim"), filepath.Join(base, "admin")
	const secret = "content of root"
	for name, c := range map[string]struct {
		plant func() error
		ok    bool
	}{
		"its own": {func() error {
			return errors.Join(os.WriteFile(at, []byte(secret), 0o600), os.Chown(at, serviceUser, serviceUser))
		}, true},
		"root's":         {func() error { return os.WriteFile(at, []byte(secret), 0o600) }, true},
		"another user's": {func() error { return errors.Join(os.WriteFile(at, []byte(secret), 0o600), os.Chown(at, 4711, 4711)) }, false},
		"link":           {func() error { return os.Symlink(victim, at) }, false},
		"second name":    {func() error { return os.Link(victim, at) }, false},
		"pipe":           {func() error { return errors.Join(syscall.Mkfifo(at, 0o600), os.Chown(at, serviceUser, serviceUser)) }, false},
		"huge": {func() error {
			return errors.Join(os.WriteFile(at, nil, 0o600), os.Truncate(at, 1<<40), os.Chown(at, serviceUser, serviceUser))
		}, false},
	} {
		must(t, os.WriteFile(victim, []byte(secret), 0o600), c.plant())
		type result struct {
			b   []byte
			err error
		}
		got := make(chan result, 1)
		go func() { b, _, err := ReadFile(at, 100); got <- result{b, err} }()
		select {
		case r := <-got:
			if (r.err == nil) != c.ok || c.ok != (string(r.b) == secret) || r.err != nil && (r.b != nil || strings.Contains(r.err.Error(), secret) || !strings.Contains(r.err.Error(), at)) {
				t.Errorf("%s: %q, %v", name, r.b, r.err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: it waits", name)
		}
		must(t, os.Remove(at))
	}
	// A link of the admin into that directory does not lift the rules there.
	must(t, os.Symlink(at, admin), os.Symlink(victim, at))
	if b, _, err := ReadFile(admin, 100); !errors.Is(err, ErrRefused) {
		t.Errorf("through the admin's link: %q, %v", b, err)
	}
	must(t, os.Remove(at), os.WriteFile(at, []byte(secret), 0o600))
	if b, _, err := ReadFile(admin, 100); err != nil || string(b) != secret {
		t.Errorf("the admin's link: %q, %v", b, err)
	}
}

// TestASwapWhileRootReadsAFile: the service's user exchanges the file for a
// link and for a second name of root's file while root reads it.
func TestASwapWhileRootReadsAFile(t *testing.T) {
	_, dir := serviceDir(t)
	at, plant, victim := filepath.Join(dir, "x"), filepath.Join(dir, "plant"), filepath.Join(filepath.Dir(dir), "victim")
	must(t, os.WriteFile(victim, []byte("victim"), 0o600))
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			_ = os.Remove(plant) // a rename between two names of one file does nothing
			switch i % 4 {
			case 0:
				_ = os.Symlink(victim, plant)
			case 2:
				_ = os.Link(victim, plant)
			default:
				_ = os.WriteFile(plant, []byte("good"), 0o600)
				_ = os.Chown(plant, serviceUser, serviceUser)
			}
			_ = os.Rename(plant, at)
			if i%40 == 2 {
				time.Sleep(settled * 3 / 2) // the second name is not new any more
			}
		}
	}()
	good, refused := 0, 0
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); {
		b, _, err := ReadFile(at, 100)
		switch {
		case err != nil:
			refused++
		case string(b) == "victim":
			t.Error("root read the file elsewhere")
			end = time.Now()
		default:
			good++
		}
	}
	close(stop)
	<-stopped
	if good == 0 || refused == 0 {
		t.Errorf("read %d times, refused %d times: the swaps were not met", good, refused)
	}
}

// TestEachLockFirstMadeByRoot: the service can use a lock that a command of
// root made first, and a second name of another file is not given away.
func TestEachLockFirstMadeByRoot(t *testing.T) {
	d, dir := serviceDir(t)
	victim := filepath.Join(filepath.Dir(dir), "victim")
	must(t, os.WriteFile(victim, nil, 0o600))
	for _, n := range LockFiles() {
		at := filepath.Join(dir, n)
		must(t, os.Link(victim, at))
		if _, err := d.Lock(context.Background(), n, Exclusive, 0); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: a planted second name: %v", n, err)
		}
		if got := ids(t, victim); got != "0:0 -rw-------" {
			t.Fatalf("%s: given away: %s", n, got)
		}
		must(t, os.Remove(at))
		l, err := d.Lock(context.Background(), n, Exclusive, 0)
		must(t, err, l.Unlock())
		if st, err := os.Lstat(at); err != nil || ownerOf(st).uid != serviceUser || st.Mode() != 0o600 {
			t.Errorf("%s: %v, %v", n, st, err)
		}
	}
}

// TestExchanged: a file is taken only if its entry was not touched while its
// names were counted, even if everything looks the same afterwards.
func TestExchanged(t *testing.T) {
	system := changed
	t.Cleanup(func() { changed, counted = system, func() {} })
	inSeconds := func(st fs.FileInfo) time.Time { return system(st).Truncate(time.Second) }
	me := os.Geteuid()
	for kind, k := range map[string]struct {
		owner  int
		others bool
		time   func(fs.FileInfo) time.Time
		skips  bool // the file needs no look
	}{
		"of somebody else":            {me + 1, false, system, false},
		"of somebody else, seconds":   {me + 1, false, inSeconds, false},
		"of the owner, several users": {me, true, system, false},
		"of root in root's directory": {0, true, system, false},
		"of the owner alone":          {me, false, system, me != 0},
	} {
		for name, c := range map[string]struct {
			meanwhile func(at, aside string) error
			again     bool
		}{
			"nothing": {func(_, _ string) error { return nil }, false},
			"removed and linked": {func(at, aside string) error {
				return errors.Join(os.Link(at, aside), os.Remove(at), os.Rename(aside, at))
			}, true},
			"another file": {func(at, aside string) error {
				return errors.Join(os.WriteFile(aside, nil, 0o600), os.Rename(aside, at))
			}, true},
			"removed": {func(at, _ string) error { return os.Remove(at) }, true},
		} {
			t.Run(kind+"/"+name, func(t *testing.T) {
				d, dir := openTest(t)
				d.owner.uid, d.others, changed = k.owner, k.others, k.time
				at, aside := filepath.Join(dir, "x"), filepath.Join(dir, "aside")
				must(t, os.WriteFile(at, nil, 0o600))
				f, err := os.Open(at) //nolint:gosec // the test's own file
				must(t, err)
				defer func() { _ = f.Close() }()
				counted = func() {}
				if again, err := d.exchanged(f, "x"); err != nil || again == k.skips {
					t.Fatalf("a new file: %v, %v", again, err)
				}
				if k.skips {
					return
				}
				counted = func() { must(t, c.meanwhile(at, aside)) }
				if again, err := d.exchanged(f, "x"); err != nil || again != c.again {
					t.Errorf("%v, %v", again, err)
				}
			})
		}
	}
}
