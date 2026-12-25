package powerloss_test

import (
	"errors"
	"io/fs"
	"math/rand/v2"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/fsutil/powerloss"
)

// after returns the different contents of name that 200 losses leave; "-" is
// for no file.
func after(d *powerloss.Disk, name string) map[string]bool {
	m := map[string]bool{}
	for seed := range uint64(200) {
		b, ok := d.After(rand.New(rand.NewPCG(1, seed))).Files()[name] //nolint:gosec // reproducible on purpose
		if !ok {
			m["-"] = true
			continue
		}
		m[string(b)] = true
	}
	return m
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// TestLoss: what is synced stays, and each missing sync shows.
func TestLoss(t *testing.T) {
	d := powerloss.New()
	check(t, fsutil.MkdirAll(d, "/a/b", 0o700))
	check(t, fsutil.Replace(d, "/a/b/f", []byte("one")))
	if m := after(d, "/a/b/f"); len(m) != 1 || !m["one"] {
		t.Fatalf("durable content: %v", m)
	}
	// A change without Sync: old, new or cut short.
	f, err := d.OpenFile("/a/b/f", 0, 0)
	check(t, err)
	_, err = f.WriteAt([]byte("+two"), 3)
	check(t, err)
	if m := after(d, "/a/b/f"); !m["one"] || !m["one+two"] || !m["one+"] || m["-"] {
		t.Fatalf("unsynced content: %v", m)
	}
	check(t, f.Sync())
	if m := after(d, "/a/b/f"); len(m) != 1 || !m["one+two"] {
		t.Fatalf("synced content: %v", m)
	}
	// Names without SyncDir: a replaced file is old or new, never missing; a
	// removed one may come back.
	d.Hook = func(op, _ string) error {
		if op == "syncdir" {
			return powerloss.ErrLie
		}
		return nil
	}
	check(t, fsutil.Replace(d, "/a/b/f", []byte("three")))
	if m := after(d, "/a/b/f"); len(m) != 2 || !m["one+two"] || !m["three"] {
		t.Fatalf("replaced: %v", m)
	}
	check(t, d.Remove("/a/b/f"))
	if m := after(d, "/a/b/f"); !m["-"] || !m["three"] {
		t.Fatalf("removed: %v", m)
	}
	check(t, fsutil.MkdirAll(d, "/c", 0o700))
	d.Hook = nil
	check(t, fsutil.Replace(d, "/c/f", []byte("x")))
	if m := after(d, "/c/f"); !m["-"] || !m["x"] {
		t.Fatalf("in a new directory: %v", m)
	}
	check(t, fsutil.MkdirAll(d, "/c", 0o700)) // it exists, but its name was never synced
	if m := after(d, "/c/f"); m["-"] {
		t.Fatalf("in a directory that existed: %v", m)
	}
	d.LoseAt(2)
	if err := fsutil.Replace(d, "/c/f", []byte("y")); !errors.Is(err, powerloss.ErrPower) || !d.Lost() {
		t.Fatalf("after the loss: %v", err)
	}
}

// TestMkdirAllUnreadableParent: a directory that exists is usable although its
// parent cannot be opened; for a new one the failed sync is an error.
func TestMkdirAllUnreadableParent(t *testing.T) {
	d := powerloss.New()
	check(t, fsutil.MkdirAll(d, "/a", 0o700))
	d.Hook = func(op, _ string) error {
		if op == "syncdir" {
			return fs.ErrPermission
		}
		return nil
	}
	check(t, fsutil.MkdirAll(d, "/a", 0o700))
	if err := fsutil.MkdirAll(d, "/b", 0o700); !errors.Is(err, fs.ErrPermission) {
		t.Fatal(err)
	}
}
