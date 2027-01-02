package identity_test

import (
	"bytes"
	"crypto"
	"encoding/pem"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/testpki"
)

// The tests of enrol --replace (LIFE-1 LI7, test 19 of the design): a failed
// replacement leaves the old identity as it was, a replacement cut off at any
// step ends as the old identity or the new one and never a mix, and the old
// private key does not stay.

const (
	oldCore = "https://core.example"
	newCore = "https://core2.example"
)

var replaceAt = time.Date(2027, 1, 2, 10, 15, 0, 0, time.UTC)

const aside = "replaced-20270102T101500Z."

// replaceCase is a state directory with an identity, data of the collector
// and a new identity to replace it with. Every identity file of the new one
// differs from the old one.
type replaceCase struct {
	dir  string
	key  crypto.Signer
	cred identity.Credentials
	old  map[string][]byte
	data []string
}

func newReplaceCase(t *testing.T) *replaceCase {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	ca, ca2 := testpki.NewRoot(t, "core CA", replaceAt), testpki.NewRoot(t, "core CA 2", replaceAt)
	k, c := creds(t, ca, scopeKey(t, "k1"))
	if _, err := identity.Save(dir, oldCore, k, c); err != nil {
		t.Fatal(err)
	}
	rc := &replaceCase{dir: dir, data: []string{"scope-versions.json", "search.json", "pause.json", "not-there.json"}}
	for _, n := range []string{"scope-versions.json", "search.json", "pause.json", "vault.json"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("old "+n+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, identity.PendingFile), []byte("a saved renewal, with a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rc.old = files(t, dir)
	rc.key, rc.cred = creds(t, ca2, scopeKey(t, "k2"))
	return rc
}

// replace runs Reservation.Replace with the data put aside and a fresh pause.json.
func (rc *replaceCase) replace(t *testing.T) (*identity.Store, identity.Replaced, error) {
	t.Helper()
	held, err := identity.Reserve(rc.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Release() }()
	return held.Replace(newCore, rc.key, rc.cred, rc.data, map[string][]byte{"pause.json": []byte("fresh stop\n")}, replaceAt)
}

// files reads the regular files of dir, the lock files left out.
func files(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if !e.Type().IsRegular() || slices.Contains(statedir.LockFiles(), e.Name()) || strings.HasPrefix(e.Name(), ".") {
			continue // temporary files of a write cut off are not the state
		}
		b, err := os.ReadFile(filepath.Clean(filepath.Join(dir, e.Name())))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = b
	}
	return out
}

// copyDir copies the regular files of dir into a new directory, as a power
// loss at this moment would leave them.
func copyDir(t *testing.T, dir string) string {
	t.Helper()
	to := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(to, 0o700); err != nil {
		t.Fatal(err)
	}
	for n, b := range files(t, dir) {
		if err := os.WriteFile(filepath.Join(to, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return to
}

// keyTemp names a temporary file in dir of a file that holds a private key.
func keyTemp(t *testing.T, dir string) string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		for _, n := range []string{"identity.pem", identity.PendingFile, identity.DamagedFile} {
			if strings.HasPrefix(e.Name(), "."+n+"-") {
				return e.Name()
			}
		}
	}
	return ""
}

func names(m map[string][]byte) []string { return slices.Sorted(maps.Keys(m)) }

func TestReplaceSavesTheNewIdentityAndPutsTheOldAside(t *testing.T) {
	rc := newReplaceCase(t)
	s, rep, err := rc.replace(t)
	if err != nil || rep.Leftover != nil {
		t.Fatalf("replace: %v, leftover %v", err, rep.Leftover)
	}
	if s.CoreURL() != newCore || rep.Aside+"." != aside {
		t.Fatalf("core %s, aside %s", s.CoreURL(), rep.Aside)
	}
	loaded, err := identity.Load(rc.dir)
	if err != nil || loaded.CoreURL() != newCore {
		t.Fatalf("load: %v", err)
	}
	got := files(t, rc.dir)
	for _, n := range []string{"ca.pem", "scope-keys.json", "identity.json", "scope-versions.json", "search.json", "pause.json"} {
		if !bytes.Equal(got[aside+n], rc.old[n]) {
			t.Errorf("%s was not put aside as it was: %q", n, got[aside+n])
		}
	}
	for _, n := range []string{"scope-versions.json", "search.json"} {
		if _, ok := got[n]; ok {
			t.Errorf("%s of the old collector is still in its place", n)
		}
	}
	if string(got["pause.json"]) != "fresh stop\n" || !bytes.Equal(got["vault.json"], rc.old["vault.json"]) {
		t.Errorf("pause.json %q, vault.json %q", got["pause.json"], got["vault.json"])
	}
	if _, ok := got[identity.JournalFile]; ok {
		t.Error("the journal stayed")
	}
	if want := []string{"ca.pem", "scope-keys.json", "identity.json", "scope-versions.json", "search.json", "pause.json"}; !slices.Equal(rep.Kept, want) {
		t.Errorf("kept %v, want %v", rep.Kept, want)
	}
}

// TestReplaceDeletesTheOldKey: no file holds the old private key afterwards,
// nor the saved renewal with its key.
func TestReplaceDeletesTheOldKey(t *testing.T) {
	rc := newReplaceCase(t)
	var oldKey []byte
	for rest := rc.old["identity.pem"]; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type == "PRIVATE KEY" {
			oldKey = pem.EncodeToMemory(b)
		}
	}
	if len(oldKey) == 0 {
		t.Fatal("no old key")
	}
	if _, _, err := rc.replace(t); err != nil {
		t.Fatal(err)
	}
	for n, b := range files(t, rc.dir) {
		if bytes.Contains(b, oldKey) || bytes.Contains(b, rc.old[identity.PendingFile]) {
			t.Errorf("%s holds the old private key", n)
		}
	}
}

// TestReplaceFailsAtEachStep: whichever step fails, the state directory is
// exactly as it was before.
func TestReplaceFailsAtEachStep(t *testing.T) {
	rc := newReplaceCase(t)
	var steps []string
	restore := identity.OnAside(func(step string) error {
		if strings.HasPrefix(step, "rename ") && !strings.HasPrefix(step, "rename "+aside) {
			steps = append(steps, step)
		}
		return nil
	})
	if _, _, err := rc.replace(t); err != nil {
		t.Fatal(err)
	}
	restore()
	if len(steps) != 8 { // identity.pem, ca.pem, scope-keys.json, identity.json, renewal.pending, and three files of data
		t.Fatalf("steps %v", steps)
	}
	plant := errors.New("planted failure")
	for i, step := range steps {
		t.Run(step, func(t *testing.T) {
			rc := newReplaceCase(t)
			n := 0
			defer identity.OnAside(func(s string) error {
				if strings.HasPrefix(s, "rename ") && !strings.HasPrefix(s, "rename "+aside) {
					if n++; n == i+1 {
						return plant
					}
				}
				return nil
			})()
			failed(t, rc, plant)
		})
	}
	for _, name := range []string{identity.JournalFile, "pause.json", "ca.pem", "scope-keys.json", "identity.json", "identity.pem"} {
		t.Run("write "+name, func(t *testing.T) {
			rc := newReplaceCase(t)
			defer identity.FailNamed(name, plant)()
			failed(t, rc, plant)
		})
	}
}

func failed(t *testing.T, rc *replaceCase, plant error) {
	t.Helper()
	_, _, err := rc.replace(t)
	if !errors.Is(err, plant) || errors.Is(err, identity.ErrNotPutBack) {
		t.Fatalf("replace: %v", err)
	}
	if got := files(t, rc.dir); !maps.EqualFunc(got, rc.old, bytes.Equal) {
		t.Fatalf("the state directory changed: %v, was %v", names(got), names(rc.old))
	}
	if s, err := identity.Load(rc.dir); err != nil || s.CoreURL() != oldCore {
		t.Fatalf("the old identity does not load: %v", err)
	}
}

// TestReplaceCutOffAnywhere: a power loss at any step, of the replacement or of
// its undoing, is ended by Recover as the old identity with its data, or, once
// the new identity.pem has its name, as the new one; never a mix.
func TestReplaceCutOffAnywhere(t *testing.T) {
	for _, fail := range []string{"", "before", "after"} {
		rc := newReplaceCase(t)
		type moment struct {
			dir      string
			newSaved bool
		}
		var moments []moment
		newSaved := false
		snap := func() { moments = append(moments, moment{copyDir(t, rc.dir), newSaved}) }
		restore := []func(){
			identity.OnAside(func(string) error { snap(); return nil }),
			identity.BeforeRename(func(string) { snap() }),
			identity.OnRename(func(_ *os.Root, name string) {
				if name == "identity.pem" {
					newSaved = true
				}
			}),
		}
		switch fail {
		case "before": // the new identity.pem never gets its name
			restore = append(restore, identity.FailNamed("identity.pem", errors.New("planted failure")))
		case "after": // it gets it, and the write is reported as failed
			restore = append(restore, identity.FailAfterNamed("identity.pem", errors.New("planted failure")))
		}
		_, _, err := rc.replace(t)
		snap()
		for _, r := range slices.Backward(restore) {
			r()
		}
		if (err != nil) != (fail != "") {
			t.Fatalf("replace, fail %v: %v", fail, err)
		}
		want := files(t, rc.dir)
		if fail == "after" && !maps.EqualFunc(want, rc.old, bytes.Equal) {
			t.Fatalf("a failed write did not end as the old state: %v", names(want))
		}
		if len(moments) < 20 {
			t.Fatalf("only %d moments", len(moments))
		}
		for i, m := range moments {
			if _, err := identity.Recover(m.dir); err != nil {
				t.Fatalf("fail %v, moment %d: recover: %v", fail, i, err)
			}
			if err := identity.Clean(m.dir); err != nil {
				t.Fatal(err)
			}
			if left := keyTemp(t, m.dir); left != "" {
				t.Errorf("fail %v, moment %d: %s is left, which can hold a private key", fail, i, left)
			}
			got := files(t, m.dir)
			if why := mixed(rc, got); why != "" {
				t.Errorf("fail %v, moment %d: %s", fail, i, why)
			}
			switch {
			case fail == "after":
				// Until the undo has begun the new identity may be kept;
				// mixed says that it is whole then.
			case m.newSaved && !maps.EqualFunc(got, want, bytes.Equal):
				t.Errorf("fail %v, moment %d: the new identity was saved, but not kept: %v", fail, i, names(got))
			case !m.newSaved && !maps.EqualFunc(got, rc.old, bytes.Equal):
				t.Errorf("fail %v, moment %d: not the old state: %v", fail, i, names(got))
			}
			if _, err := identity.Load(m.dir); err != nil {
				t.Errorf("fail %v, moment %d: %v", fail, i, err)
			}
		}
	}
}

// mixed says why got is neither the old identity with its data nor the new one
// with the data put aside, or "".
func mixed(rc *replaceCase, got map[string][]byte) string {
	old := true
	for _, n := range []string{"identity.pem", "ca.pem", "scope-keys.json", "identity.json", "scope-versions.json", "search.json", "pause.json"} {
		old = old && bytes.Equal(got[n], rc.old[n])
	}
	if old {
		return ""
	}
	switch {
	case bytes.Equal(got["identity.pem"], rc.old["identity.pem"]):
		return "the old identity.pem with other files"
	case string(got["ca.pem"]) != rc.cred.CABundle, !bytes.Contains(got["identity.json"], []byte(newCore)), !bytes.Contains(got["scope-keys.json"], []byte(`"k2"`)):
		return "a new identity.pem with an old file"
	case got["scope-versions.json"] != nil || got["search.json"] != nil || string(got["pause.json"]) != "fresh stop\n":
		return "the new identity with the old collector's data"
	}
	return ""
}

// TestRecoverRefusesAJournalItCannotRead: a journal that names a path, or of
// another version, changes nothing.
func TestRecoverRefusesAJournalItCannotRead(t *testing.T) {
	for name, j := range map[string]string{
		"a path":          `{"version":1,"aside":"replaced-20270102T101500Z","names":["identity.pem","../outside"]}`,
		"another version": `{"version":2,"aside":"replaced-20270102T101500Z","names":["identity.pem"]}`,
		"another aside":   `{"version":1,"aside":"../x","names":["identity.pem"]}`,
		"not json":        `replaced`,
	} {
		t.Run(name, func(t *testing.T) {
			rc := newReplaceCase(t)
			if err := os.WriteFile(filepath.Join(rc.dir, identity.JournalFile), []byte(j), 0o600); err != nil {
				t.Fatal(err)
			}
			before := files(t, rc.dir)
			found, err := identity.Recover(rc.dir)
			if !found || err == nil || !strings.Contains(err.Error(), "cannot be read") {
				t.Fatalf("recover: %v, %v", found, err)
			}
			if !maps.EqualFunc(files(t, rc.dir), before, bytes.Equal) {
				t.Fatal("the state directory changed")
			}
		})
	}
	// The allowed case beside the refusals: no journal is nothing to do.
	rc := newReplaceCase(t)
	if found, err := identity.Recover(rc.dir); found || err != nil {
		t.Fatalf("recover without a journal: %v, %v", found, err)
	}
}

// TestReplaceRefusesBeforeItChangesAnything: a fresh file that is not put
// aside, and a directory without an identity.
func TestReplaceRefusesBeforeItChangesAnything(t *testing.T) {
	rc := newReplaceCase(t)
	held, err := identity.Reserve(rc.dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := held.Replace(newCore, rc.key, rc.cred, nil, map[string][]byte{"pause.json": []byte("x\n")}, replaceAt); err == nil {
		t.Error("a fresh file that was not put aside was written")
	}
	if _, _, err := held.Replace(newCore, rc.key, rc.cred, nil, map[string][]byte{"identity.pem": []byte("x\n")}, replaceAt); err == nil {
		t.Error("a fresh identity.pem was taken")
	}
	_ = held.Release()
	if !maps.EqualFunc(files(t, rc.dir), rc.old, bytes.Equal) {
		t.Fatal("the state directory changed")
	}
	if err := os.Remove(filepath.Join(rc.dir, "identity.pem")); err != nil {
		t.Fatal(err)
	}
	held, err = identity.Reserve(rc.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Release() }()
	if _, _, err := held.Replace(newCore, rc.key, rc.cred, nil, nil, replaceAt); err == nil || !strings.Contains(err.Error(), "no identity to replace") {
		t.Fatalf("replace without an identity: %v", err)
	}
}
