package identity_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/testpki"
)

var identityFiles = []string{"ca.pem", "scope-keys.json", "identity.json", "identity.pem"}

// TestSaveReplacesPlantedLinks: a hard link or a symbolic link under a final
// name is replaced by the rename; the file it pointed at keeps its content.
// (The owner part needs root: handover_unix_test.go.)
func TestSaveReplacesPlantedLinks(t *testing.T) {
	ca := testpki.NewRoot(t, "core CA", time.Now())
	key, cred := creds(t, ca, scopeKey(t, "k1"))
	base := t.TempDir()
	dir := filepath.Join(base, "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	victims := map[string]string{"ca.pem": filepath.Join(base, "hard-victim"), "identity.pem": filepath.Join(base, "soft-victim")}
	for _, v := range victims {
		if err := os.WriteFile(v, []byte("victim"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(victims["ca.pem"], filepath.Join(dir, "ca.pem")); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	if err := os.Symlink(victims["identity.pem"], filepath.Join(dir, "identity.pem")); err != nil {
		t.Logf("no symbolic links here (%v): only the hard link is tested", err)
	}
	if _, err := identity.Save(dir, "https://core.example", key, cred); err != nil {
		t.Fatal(err)
	}
	for _, n := range identityFiles {
		if st, err := os.Lstat(filepath.Join(dir, n)); err != nil || !st.Mode().IsRegular() {
			t.Errorf("%s: %v, %v: want a regular file", n, st, err)
		}
	}
	for n, v := range victims {
		if b, err := os.ReadFile(filepath.Clean(v)); err != nil || string(b) != "victim" {
			t.Errorf("the file linked under %s was written to: %q, %v", n, b, err)
		}
	}
	if _, err := identity.Load(dir); err != nil {
		t.Fatalf("the saved identity does not load: %v", err)
	}
	if ents, err := besidesTheLock(dir); err != nil || len(ents) != len(identityFiles) {
		t.Errorf("state directory holds %d entries (%v), want %d: no temporary file may stay", len(ents), err, len(identityFiles))
	}
}

// TestSaveStaysInTheDirectoryItOpened: the state directory's path is swapped
// for a link to another directory while Save is writing (here: right after
// the first file got its name). Save used to follow the path for every
// later file, so root wrote the rest of the identity, the private key
// included, into the other directory (Sentinel P40-4 on collector #40). It
// now works through one handle on the directory it opened: every file lands
// there and the other directory gets nothing.
func TestSaveStaysInTheDirectoryItOpened(t *testing.T) {
	ca := testpki.NewRoot(t, "core CA", time.Now())
	key, cred := creds(t, ca, scopeKey(t, "k1"))
	base := t.TempDir()
	dir, moved, other := filepath.Join(base, "state"), filepath.Join(base, "state-moved"), filepath.Join(base, "other")
	for _, d := range []string{dir, other} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	swapped, skip := false, ""
	restore := identity.OnRename(func(*os.Root, string) {
		if swapped || skip != "" {
			return
		}
		if err := os.Rename(dir, moved); err != nil {
			skip = "an open directory cannot be renamed here: " + err.Error()
			return
		}
		if err := os.Symlink(other, dir); err != nil {
			skip = "no symbolic links here: " + err.Error()
			if err := os.Rename(moved, dir); err != nil {
				t.Errorf("the directory was not put back: %v", err)
			}
			return
		}
		swapped = true
	})
	defer restore()
	_, err := identity.Save(dir, "https://core.example", key, cred)
	if skip != "" {
		t.Skip(skip)
	}
	if err != nil || !swapped {
		t.Fatalf("save: %v (swapped %t)", err, swapped)
	}
	if ents, err := os.ReadDir(other); err != nil || len(ents) != 0 {
		t.Errorf("the directory the path was pointed at holds %d entries (%v), want none", len(ents), err)
	}
	ents, err := besidesTheLock(moved)
	if err != nil || len(ents) != len(identityFiles) {
		t.Fatalf("the opened directory holds %d entries (%v), want the %d identity files", len(ents), err, len(identityFiles))
	}
	if _, err := identity.Load(moved); err != nil {
		t.Fatalf("the identity in the opened directory does not load: %v", err)
	}
}
