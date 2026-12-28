package identity_test

import (
	"bytes"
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

// TestSetMarkBesideARenewal: a renewal is stopped in the middle of its write
// while the mark is set, and the other way round. Both the new certificate and
// the mark are there at the end: neither writes back what it read before.
func TestSetMarkBesideARenewal(t *testing.T) {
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
			s, _ := marked(t, ca)
			key, cred := creds(t, ca, scopeKey(t, "k1"))
			cred.CollectorID, cred.ScopeSigningKeys = s.CollectorID(), s.ScopeKeys()
			renew := func() error { return s.Replace(key, cred) }
			mark := func() error { _, err := identity.SetMark(s.Dir(), markKeyID, time.Now()); return err }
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
			if m, is, err := identity.ReadMark(s.Dir()); !is || err != nil || m.KeyID != markKeyID {
				t.Errorf("the mark is lost: %+v, %v", m, err)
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
