package identity_test

import (
	"bytes"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/testpki"
)

const (
	markBegin = "-----BEGIN MEISCOPE METADATA-ONLY MODE-----\n"
	markEnd   = "-----END MEISCOPE METADATA-ONLY MODE-----\n"
	markKeyID = "abcdefghijkl2345"
	markJSON  = `{"version":1,"key_id":"` + markKeyID + `","since":"2026-12-27T08:00:00Z"}`
)

func markOf(content string) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "MEISCOPE METADATA-ONLY MODE", Bytes: []byte(content)}))
}

// marked saves an identity and returns its directory and a function that puts
// text at the end of identity.pem.
func marked(t *testing.T, ca *testpki.CA) (*identity.Store, func(text string)) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	key, cred := creds(t, ca, scopeKey(t, "k1"))
	s, err := identity.Save(dir, "https://core.example", key, cred)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "identity.pem")
	plain, err := os.ReadFile(p) //nolint:gosec // a file of the test
	if err != nil {
		t.Fatal(err)
	}
	return s, func(text string) {
		if err := os.WriteFile(p, append(bytes.Clone(plain), text...), 0o600); err != nil { //nolint:gosec // a file of the test
			t.Fatal(err)
		}
	}
}

// TestReadMark: there is a mark, there is none, or nobody can tell. A mark that
// is damaged in any way is never "none", and never keeps the identity from
// being loaded: its certificate has to be renewed all the same.
func TestReadMark(t *testing.T) {
	s, add := marked(t, testpki.NewRoot(t, "core CA", time.Now()))
	good := markOf(markJSON)
	for name, c := range map[string]struct {
		text   string
		marked bool
		err    error
	}{
		"none":                 {"", false, nil},
		"a comment":            {"a line of text\n", false, nil},
		"a mark":               {good, true, nil},
		"twice":                {good + good, false, identity.ErrMark},
		"a newer version":      {markOf(strings.Replace(markJSON, `:1,`, `:2,`, 1)), false, identity.ErrMark},
		"no version":           {markOf(strings.Replace(markJSON, `"version":1,`, ``, 1)), false, identity.ErrMark},
		"no key":               {markOf(strings.Replace(markJSON, markKeyID, ``, 1)), false, identity.ErrMark},
		"a key id with spaces": {markOf(strings.Replace(markJSON, "abcd", "a  d", 1)), false, identity.ErrMark},
		"no time":              {markOf(strings.Replace(markJSON, "2026-12-27T08:00:00Z", "0001-01-01T00:00:00Z", 1)), false, identity.ErrMark},
		"no JSON":              {markOf("metadata only"), false, identity.ErrMark},
		"empty":                {markBegin + markEnd, false, identity.ErrMark},
		"bad base64":           {strings.Replace(good, "ey", "%%", 1), false, identity.ErrMark},
		"no end":               {strings.TrimSuffix(good, markEnd), false, identity.ErrMark},
		"no begin":             {strings.TrimPrefix(good, markBegin), false, identity.ErrMark},
		"good and damaged":     {good + markBegin, false, identity.ErrMark},
	} {
		add(c.text)
		m, is, err := identity.ReadMark(s.Dir())
		if is != c.marked || !errors.Is(err, c.err) {
			t.Errorf("%s: %v, %v", name, is, err)
		}
		if want := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC); is && (m.KeyID != markKeyID || !m.Since.Equal(want)) {
			t.Errorf("%s: %+v", name, m)
		}
		if _, err := identity.Load(s.Dir()); err != nil {
			t.Errorf("%s: the identity is not loaded: %v", name, err)
		}
	}
	if err := os.Remove(filepath.Join(s.Dir(), "identity.pem")); err != nil {
		t.Fatal(err)
	}
	if _, is, err := identity.ReadMark(s.Dir()); is || err == nil {
		t.Errorf("without identity.pem: %v, %v", is, err)
	}
}

// TestReadMarkWithADamagedName: also a mark whose name is damaged at both ends
// is not "none". identity.Load refuses the file, but not everything that
// collects loads it.
func TestReadMarkWithADamagedName(t *testing.T) {
	s, add := marked(t, testpki.NewRoot(t, "core CA", time.Now()))
	good := markOf(markJSON)
	for _, text := range []string{
		strings.ReplaceAll(good, "METADATA", "MXTADATA"),
		good + strings.ReplaceAll(good, "ONLY", "ONLX"),
	} {
		add(text)
		if _, is, err := identity.ReadMark(s.Dir()); is || !errors.Is(err, identity.ErrMark) {
			t.Errorf("%v, %v for %s", is, err, text)
		}
	}
}

// TestARenewalKeepsTheMark: whatever the mark is on the disk when the renewed
// certificate is written, it stays, also when it was set or taken away after
// this process had read the file.
func TestARenewalKeepsTheMark(t *testing.T) {
	ca := testpki.NewRoot(t, "core CA", time.Now())
	good := markOf(markJSON)
	for name, c := range map[string]struct {
		loaded, now string
		marked      bool
		err         error
	}{
		"there from the start": {good, good, true, nil},
		"set meanwhile":        {"", good, true, nil},
		"taken away meanwhile": {good, "", false, nil},
		"never there":          {"", "", false, nil},
		"damaged":              {good, strings.TrimSuffix(good, markEnd), false, identity.ErrMark},
		"unknown version":      {"", markOf(`{"version":7}`), false, identity.ErrMark},
	} {
		first, add := marked(t, ca)
		add(c.loaded)
		s, err := identity.Load(first.Dir())
		if err != nil {
			t.Fatal(err)
		}
		add(c.now)
		for range 2 { // the second renewal keeps what the first one wrote
			key, cred := creds(t, ca, scopeKey(t, "k1"))
			cred.CollectorID, cred.ScopeSigningKeys = s.CollectorID(), s.ScopeKeys()
			if err := s.Replace(key, cred); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if _, is, err := identity.ReadMark(s.Dir()); is != c.marked || !errors.Is(err, c.err) {
				t.Errorf("%s: after the renewal: %v, %v", name, is, err)
			}
		}
		if raw, err := os.ReadFile(filepath.Join(s.Dir(), "identity.pem")); err != nil || c.err == nil && strings.Contains(string(raw), good) != c.marked {
			t.Errorf("%s: the mark is not as it was: %v", name, err)
		}
	}
}

// TestARenewalWithoutTheFile: identity.pem is gone or cannot be read when a
// renewal is written. The mark that was read last goes into the new file; a
// file that cannot be read is not replaced, because its mark would be lost.
func TestARenewalWithoutTheFile(t *testing.T) {
	ca := testpki.NewRoot(t, "core CA", time.Now())
	first, add := marked(t, ca)
	s, err := identity.Load(first.Dir())
	if err != nil {
		t.Fatal(err)
	}
	add(markOf(markJSON)) // the first renewal reads it
	p := filepath.Join(s.Dir(), "identity.pem")
	renew := func() error {
		key, cred := creds(t, ca, scopeKey(t, "k1"))
		cred.CollectorID, cred.ScopeSigningKeys = s.CollectorID(), s.ScopeKeys()
		return s.Replace(key, cred)
	}
	if err := errors.Join(renew(), os.Remove(p), renew()); err != nil {
		t.Fatal(err)
	}
	if _, is, err := identity.ReadMark(s.Dir()); !is || err != nil {
		t.Errorf("the mark is lost: %v", err)
	}
	if err := os.Truncate(p, 2<<20); err != nil { // more than is read
		t.Fatal(err)
	}
	if err := renew(); err == nil {
		t.Error("a file that could not be read was replaced")
	}
	if st, err := os.Stat(p); err != nil || st.Size() != 2<<20 {
		t.Errorf("identity.pem was changed: %v", err)
	}
}
