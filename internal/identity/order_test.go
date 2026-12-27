package identity_test

import (
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/testpki"
)

// renamed records the names of the files that f gives their final name, in
// order.
func renamed(f func()) []string {
	var names []string
	restore := identity.OnRename(func(_ *os.Root, name string) { names = append(names, name) })
	defer restore()
	f()
	return names
}

// TestIdentityPEMIsWrittenLast: the rename of identity.pem makes an
// enrolment or a renewal current for every other process, so the three files
// that go with it must be in place by then. The order of those three does
// not matter.
func TestIdentityPEMIsWrittenLast(t *testing.T) {
	ca := testpki.NewRoot(t, "core CA", time.Now())
	k1 := scopeKey(t, "k1")
	dir := filepath.Join(t.TempDir(), "state")
	var s *identity.Store
	for _, step := range []struct {
		name string
		do   func() error
	}{
		{"Save", func() (err error) {
			key, cred := creds(t, ca, k1)
			s, err = identity.Save(dir, "https://core.example", key, cred)
			return err
		}},
		{"Replace", func() error {
			key, cred := creds(t, ca, k1)
			return s.Replace(key, cred)
		}},
	} {
		var err error
		got := renamed(func() { err = step.do() })
		if err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if len(got) == 0 || got[len(got)-1] != "identity.pem" {
			t.Errorf("%s wrote %v: identity.pem must be the last", step.name, got)
		}
		if want := slices.Sorted(slices.Values(identityFiles)); !slices.Equal(slices.Sorted(slices.Values(got)), want) {
			t.Errorf("%s wrote %v, want each of %v once", step.name, got, want)
		}
	}
}

// TestAnIdentityFileWithoutContentIsNotWritten: when the content of one of
// the four files is missing or empty, whichever it is, the write fails and
// the files that are there stay as they are.
func TestAnIdentityFileWithoutContentIsNotWritten(t *testing.T) {
	full := map[string][]byte{}
	for _, n := range identityFiles {
		full[n] = []byte("new " + n)
	}
	dir := t.TempDir()
	for _, n := range identityFiles {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	before := stateFiles(t, dir)
	for _, n := range identityFiles {
		missing, empty := maps.Clone(full), maps.Clone(full)
		delete(missing, n)
		empty[n] = []byte{}
		for what, data := range map[string]map[string][]byte{"missing": missing, "empty": empty} {
			if err := identity.WriteFiles(dir, data); err == nil || !strings.Contains(err.Error(), "write "+n+":") {
				t.Errorf("%s %s: error %v, want one that names it", n, what, err)
			}
			if got := stateFiles(t, dir); !maps.EqualFunc(got, before, bytes.Equal) {
				t.Fatalf("%s %s: the state directory was changed: %q", n, what, got)
			}
		}
	}
	if err := identity.WriteFiles(dir, full); err != nil {
		t.Fatalf("control, all four present: %v", err)
	}
	if got := stateFiles(t, dir); !maps.EqualFunc(got, full, bytes.Equal) {
		t.Fatalf("control: wrote %q, want %q", got, full)
	}
}

// TestReplaceSavesNothingFirst: the way with one step writes no saved renewal at
// any moment.
func TestReplaceSavesNothingFirst(t *testing.T) {
	p := newPending(t)
	names := renamed(func() {
		if err := p.store.Replace(p.key, p.cred); err != nil {
			t.Error(err)
		}
	})
	if len(names) != len(identityFiles) || slices.Contains(names, identity.PendingFile) {
		t.Errorf("wrote %v", names)
	}
}
