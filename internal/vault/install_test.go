package vault

import (
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/fsutil/powerloss"
)

// disk is a state directory that can lose power.
type disk struct{ *powerloss.Disk }

func (d disk) Read(name string, _ int64) ([]byte, fs.FileMode, error) {
	b, ok := d.Files()["/"+name]
	if !ok {
		return nil, 0, fs.ErrNotExist
	}
	return b, 0o600, nil
}

func (disk) Clean(string) error { return nil }

const credFile = "c.age"

// onDisk writes the files of d to a directory of its own.
func (h host) onDisk(d *powerloss.Disk) host {
	h.t.Helper()
	dir, err := os.MkdirTemp(h.dir, "after-")
	h.must(err)
	for name, b := range d.Files() {
		h.must(os.WriteFile(filepath.Join(dir, name), b, 0o600))
	}
	return host{h.t, dir, credential.FileSource{Path: filepath.Join(dir, credFile), IdentityPath: h.file.IdentityPath}}
}

// is says what of the setup and the mark is there.
func (h host) is() (setup, mark bool) {
	h.t.Helper()
	c, err := h.file.Contents()
	h.must(err)
	_, err = os.Stat(filepath.Join(h.dir, FileName))
	return err == nil, c.VaultNames != nil
}

// atEveryLoss runs step on a disk with the files of h, lets the power go at
// each of its operations, and calls check with what the next start finds, and
// again after the same step has been repeated there.
func atEveryLoss(t *testing.T, h host, step func(disk, *credential.Locked) error, check func(t *testing.T, h host, done bool)) {
	t.Helper()
	start := func() disk {
		d := powerloss.New()
		for _, name := range []string{credFile, FileName} {
			if b, err := os.ReadFile(filepath.Join(h.dir, name)); err == nil { //nolint:gosec // the test's own file
				d.Put("/"+name, b)
			}
		}
		return disk{d}
	}
	run := func(d disk) error { return step(d, credential.LockedIn(d, credFile, h.file)) }
	for op, finished := 1, false; !finished; op++ {
		for seed := range uint64(40) {
			d := start()
			d.LoseAt(op)
			err := run(d)
			finished = !d.Lost()
			if finished && err != nil {
				t.Fatal(err)
			}
			next := disk{d.After(rand.New(rand.NewPCG(seed, uint64(op))))} //nolint:gosec // a test
			check(t, h.onDisk(next.Disk), err == nil)
			if err := run(next); err != nil {
				t.Fatalf("operation %d, repeated: %v", op, err)
			}
			check(t, h.onDisk(next.After(rand.New(rand.NewPCG(seed, 0)))), true) //nolint:gosec // a test
			if t.Failed() {
				t.Fatalf("power loss at operation %d, seed %d", op, seed)
			}
		}
	}
}

// TestPowerLossDuringApply: the old value is there until the setup is, then it
// is never used again, and the mark is never there without the setup.
func TestPowerLossDuringApply(t *testing.T) {
	works := &fakeReader{values: map[string]string{"api_token": "vault"}}
	for name, prepare := range map[string]func(h host){
		"value in the file": func(h host) { h.set("api_token", "old") },
		"no value":          func(host) {},
		"another setup": func(h host) {
			h.mark()
			h.setup(azureMI)
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			prepare(h)
			before := get(h.open(works), "api_token")
			atEveryLoss(t, h, func(d disk, l *credential.Locked) error {
				return Apply(d, l, []byte(hashi), []string{"api_token"})
			}, func(t *testing.T, h host, done bool) {
				setup, mark := h.is()
				got, local := get(h.open(works), "api_token"), get(h.open(works), "local_token")
				switch {
				case mark && !setup:
					t.Error("a mark without a setup")
				case done && (!mark || got != "vault"), setup && got != "vault" && got != "both", !setup && got != before, local != "local":
					t.Errorf("done %v, setup %v, mark %v: api_token gives %q, local_token %q", done, setup, mark, got, local)
				}
			})
		})
	}
}

// TestPowerLossDuringRemove: the mark goes last, and a setup that was removed
// does not come back.
func TestPowerLossDuringRemove(t *testing.T) {
	h := newHost(t)
	h.mark()
	h.setup(hashi)
	atEveryLoss(t, h, func(d disk, l *credential.Locked) error {
		c, err := l.Contents()
		if err != nil {
			return err
		}
		_, installed := d.Files()["/"+FileName]
		return Remove(d, l, installed, c.VaultNames != nil)
	}, func(t *testing.T, h host, done bool) {
		if setup, mark := h.is(); setup && !mark || done && (setup || mark) {
			t.Errorf("done %v: setup %v, mark %v", done, setup, mark)
		}
		if got := get(h.open(nil), "local_token"); got != "local" {
			t.Errorf("local_token: %q", got)
		}
	})
}

// TestRemoveOfASetupAlone: without a mark there is no later step whose sync
// could stand in for the one after the removal.
func TestRemoveOfASetupAlone(t *testing.T) {
	h := newHost(t)
	h.setup(hashi)
	atEveryLoss(t, h, func(d disk, l *credential.Locked) error {
		_, installed := d.Files()["/"+FileName]
		return Remove(d, l, installed, false)
	}, func(t *testing.T, h host, done bool) {
		if setup, _ := h.is(); done && setup {
			t.Error("the setup came back")
		}
	})
}
