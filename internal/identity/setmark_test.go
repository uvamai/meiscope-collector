package identity_test

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/statedir/lockelsewhere"
	"github.com/uvamai/meiscope-collector/internal/testpki"
)

// TestSetMark: the mark is put behind what is in the file, one for the same key
// is kept with its time, and any other one is refused with the file as it was.
func TestSetMark(t *testing.T) {
	s, add := marked(t, testpki.NewRoot(t, "core CA", time.Now()))
	good := markOf(markJSON)
	at := time.Date(2026, 12, 28, 9, 30, 15, 999, time.FixedZone("", 4*3600))
	first := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		before, keyID string
		since         time.Time
		err           error
	}{
		"no mark":            {"", markKeyID, at.UTC().Truncate(time.Second), nil},
		"behind a comment":   {"a line of text\n", markKeyID, at.UTC().Truncate(time.Second), nil},
		"the same key":       {good, markKeyID, first, nil},
		"another key":        {good, strings.Repeat("b", 16), time.Time{}, identity.ErrOtherMark},
		"damaged":            {strings.TrimSuffix(good, markEnd), markKeyID, time.Time{}, identity.ErrMark},
		"a newer version":    {markOf(`{"version":2}`), markKeyID, time.Time{}, identity.ErrMark},
		"an open line":       {"a line without an end", markKeyID, time.Time{}, identity.ErrMark},
		"not the id of keys": {"", "db01.example", time.Time{}, errAny},
		"no id":              {"", "", time.Time{}, errAny},
	} {
		add(c.before)
		before := stateFiles(t, s.Dir())
		file := filepath.Join(s.Dir(), "identity.pem")
		old, serr := os.Stat(file)
		if serr != nil {
			t.Fatal(serr)
		}
		_ = os.SameFile(old, old) // Windows looks up which file it is only now, not at Stat
		m, err := identity.SetMark(s.Dir(), c.keyID, at)
		after := stateFiles(t, s.Dir())
		delete(before, identity.LockFile)
		delete(after, identity.LockFile)
		if c.err != nil {
			if err == nil || c.err != errAny && !errors.Is(err, c.err) || !maps.EqualFunc(before, after, bytes.Equal) { //nolint:errorlint // the marker of this test
				t.Errorf("%s: %v, or a file was changed", name, err)
			}
			continue
		}
		if st, err := os.Stat(file); err != nil || os.SameFile(old, st) {
			t.Errorf("%s: the file was not written: %v", name, err)
		}
		read, is, rerr := identity.ReadMark(s.Dir())
		if err != nil || rerr != nil || !is || read != m || m.KeyID != c.keyID || !m.Since.Equal(c.since) {
			t.Errorf("%s: %+v, %+v, %v, %v", name, m, read, err, rerr)
		}
		if !bytes.HasPrefix(after["identity.pem"], before["identity.pem"]) {
			t.Errorf("%s: what was in the file is not there any more", name)
		}
		delete(before, "identity.pem")
		delete(after, "identity.pem")
		if !maps.EqualFunc(before, after, bytes.Equal) {
			t.Errorf("%s: another file was changed", name)
		}
		if _, err := identity.Load(s.Dir()); err != nil {
			t.Errorf("%s: the identity is not loaded: %v", name, err)
		}
	}
	if _, err := identity.SetMark(filepath.Join(t.TempDir(), "none"), markKeyID, at); err == nil {
		t.Error("a mark without a directory")
	}
	if _, err := identity.SetMark(t.TempDir(), markKeyID, at); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a mark without an identity: %v", err)
	}
}

var errAny = errors.New("any error")

// TestSetMarkRemovesWhatACrashLeft: such a file can hold the private key.
func TestSetMarkRemovesWhatACrashLeft(t *testing.T) {
	s, _ := marked(t, testpki.NewRoot(t, "core CA", time.Now()))
	left := filepath.Join(s.Dir(), ".identity.pem-CRASH")
	if err := os.WriteFile(left, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := identity.SetMark(s.Dir(), markKeyID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(left); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("still there: %v", err)
	}
}

// TestSetMarkWaitsForAnotherProcess: a renewal in another process holds the lock.
func TestSetMarkWaitsForAnotherProcess(t *testing.T) {
	s, _ := marked(t, testpki.NewRoot(t, "core CA", time.Now()))
	t.Cleanup(identity.SetLockWait(100 * time.Millisecond))
	release := lockelsewhere.Hold(t, s.Dir(), statedir.IdentityLock, statedir.Exclusive)
	if _, err := identity.SetMark(s.Dir(), markKeyID, time.Now()); !errors.Is(err, statedir.ErrLocked) {
		t.Errorf("beside a writer: %v", err)
	}
	if _, is, err := identity.ReadMark(s.Dir()); is || err != nil {
		t.Errorf("a mark was set: %v, %v", is, err)
	}
	release()
	if _, err := identity.SetMark(s.Dir(), markKeyID, time.Now()); err != nil {
		t.Error(err)
	}
}

// TestChangeAndRemoveMark: only the mark is changed, wherever it is in the file,
// and only the one that the caller knows.
func TestChangeAndRemoveMark(t *testing.T) {
	s, add := marked(t, testpki.NewRoot(t, "core CA", time.Now()))
	file := filepath.Join(s.Dir(), "identity.pem")
	good, to := markOf(markJSON), strings.Repeat("b", 16)
	at := time.Date(2026, 12, 28, 9, 30, 15, 999, time.FixedZone("", 4*3600))
	for name, c := range map[string]struct {
		text, from string
		rest       string // what is behind the identity without the mark
		err        error
	}{
		"the last thing":        {good, markKeyID, "", nil},
		"between texts":         {"before\n" + good + "after\n", markKeyID, "before\nafter\n", nil},
		"line ends of Windows":  {"before\r\n" + strings.ReplaceAll(good, "\n", "\r\n") + "after\r\n", markKeyID, "before\r\nafter\r\n", nil},
		"no line end":           {strings.TrimSuffix(good, "\n"), markKeyID, "", nil},
		"another key":           {good, to, "", identity.ErrOtherMark},
		"no mark":               {"", markKeyID, "", identity.ErrOtherMark},
		"no mark and no key id": {"", "", "", identity.ErrOtherMark},
		"twice":                 {good + good, markKeyID, "", identity.ErrMark},
		"damaged":               {strings.TrimSuffix(good, markEnd), markKeyID, "", identity.ErrMark},
		"a newer version":       {markOf(`{"version":2}`), markKeyID, "", identity.ErrMark},
	} {
		for what, change := range map[string]func() error{
			"change": func() error { return identity.ChangeMark(s.Dir(), c.from, to, at) },
			"remove": func() error { return identity.RemoveMark(s.Dir(), c.from) },
		} {
			add("")
			plain := stateFiles(t, s.Dir())["identity.pem"]
			add(c.text)
			before := stateFiles(t, s.Dir())
			err := change()
			after := stateFiles(t, s.Dir())
			delete(before, identity.LockFile)
			delete(after, identity.LockFile)
			if c.err != nil {
				if !errors.Is(err, c.err) || !maps.EqualFunc(before, after, bytes.Equal) {
					t.Errorf("%s, %s: %v, or a file was changed", what, name, err)
				}
				continue
			}
			want := string(plain) + c.rest
			m, is, rerr := identity.ReadMark(s.Dir())
			if what == "change" {
				want += markOf(`{"version":1,"key_id":"` + to + `","since":"2026-12-28T05:30:15Z"}`)
				if !is || m.KeyID != to || !m.Since.Equal(at.Truncate(time.Second)) {
					t.Errorf("%s, %s: %+v", what, name, m)
				}
			} else if is {
				t.Errorf("%s, %s: there is a mark", what, name)
			}
			if err != nil || rerr != nil || string(after["identity.pem"]) != want {
				t.Errorf("%s, %s: %v, %v, or more than the mark was changed", what, name, err, rerr)
			}
			delete(before, "identity.pem")
			delete(after, "identity.pem")
			if !maps.EqualFunc(before, after, bytes.Equal) {
				t.Errorf("%s, %s: another file was changed", what, name)
			}
			if _, err := identity.Load(s.Dir()); err != nil {
				t.Errorf("%s, %s: the identity is not loaded: %v", what, name, err)
			}
		}
	}
	add(good)
	before := stateFiles(t, s.Dir())["identity.pem"]
	if err := identity.ChangeMark(s.Dir(), markKeyID, "db01.example", at); err == nil {
		t.Error("a mark with another word than the id of a key")
	}
	if now, err := os.ReadFile(file); err != nil || !bytes.Equal(now, before) { //nolint:gosec // a file of the test
		t.Errorf("the file was changed: %v", err)
	}
}

// TestMarkBesideARenewal: a renewal is stopped in the middle of its write while the
// mark is set, changed or removed, and the other way round. Both the new
// certificate and the change are there at the end: neither writes back what it read
// before. The renewal is also one that was saved and is used only later.
func TestMarkBesideARenewal(t *testing.T) {
	other := strings.Repeat("b", 16)
	for name, c := range map[string]struct {
		before string
		change func(dir string) error
		after  string // the key id
	}{
		"set":    {"", func(dir string) error { _, err := identity.SetMark(dir, markKeyID, time.Now()); return err }, markKeyID},
		"change": {markOf(markJSON), func(dir string) error { return identity.ChangeMark(dir, markKeyID, other, time.Now()) }, other},
		"remove": {markOf(markJSON), func(dir string) error { return identity.RemoveMark(dir, markKeyID) }, ""},
	} {
		for _, saved := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, saved %v", name, saved), func(t *testing.T) { markBesideARenewal(t, saved, c.before, c.change, c.after) })
		}
	}
}

func markBesideARenewal(t *testing.T, saved bool, before string, change func(dir string) error, after string) {
	t.Helper()
	ca := testpki.NewRoot(t, "core CA", time.Now())
	for name, c := range map[string]struct {
		stopAt    string // the file that the first one is about to put in its place
		markFirst bool
	}{
		"the renewal writes": {"scope-keys.json", false},
		"the renewal ends":   {"identity.pem", false},
		"the mark is set":    {"identity.pem", true},
	} {
		t.Run(name, func(t *testing.T) {
			s, add := marked(t, ca)
			add(before)
			s, err := identity.Load(s.Dir()) // as a service that has read the file before the change
			if err != nil {
				t.Fatal(err)
			}
			key, cred := credsFrom(t, ca, time.Now(), s.ScopeKeys()...)
			renew := func() error { return s.Replace(key, cred) }
			if saved {
				if err := s.SaveRenewal(key, cred); err != nil {
					t.Fatal(err)
				}
				renew = s.UseRenewal
			}
			mark := func() error { return change(s.Dir()) }
			first, second := renew, mark
			if c.markFirst {
				first, second = mark, renew
			}
			stopped, goOn := make(chan struct{}), make(chan struct{})
			once := false // only the first one comes here before goOn is closed
			t.Cleanup(identity.BeforeRename(func(name string) {
				select {
				case <-goOn:
				default:
					if name == c.stopAt && !once {
						once = true
						close(stopped)
						<-goOn
					}
				}
			}))
			errs := make(chan error, 2)
			go func() { errs <- first() }()
			<-stopped
			go func() { errs <- second() }()
			// Without the lock the second one ends now, with the lock it waits.
			early := 0
			select {
			case err := <-errs:
				early++
				t.Errorf("the second one did not wait: %v", err)
			case <-time.After(300 * time.Millisecond):
			}
			close(goOn)
			for range 2 - early {
				if err := <-errs; err != nil {
					t.Error(err)
				}
			}
			if m, _, err := identity.ReadMark(s.Dir()); err != nil || m.KeyID != after {
				t.Errorf("the mark is %+v, want key %q: %v", m, after, err)
			}
			now, err := identity.Load(s.Dir())
			if err != nil {
				t.Fatal(err)
			}
			got, _, _ := now.Current()
			if want, _, _ := s.Current(); !slices.EqualFunc(got.Certificate, want.Certificate, bytes.Equal) {
				t.Error("the renewed certificate is lost")
			}
		})
	}
}
