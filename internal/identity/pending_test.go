package identity_test

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/testpki"
)

const pendingURL = "https://core.example"

// pendingSetup is an enrolled directory whose certificate began an hour ago, and
// a renewal that is not saved yet.
type pendingSetup struct {
	ca    *testpki.CA
	now   time.Time
	keys  []identity.ScopeSigningKey
	dir   string
	store *identity.Store
	key   crypto.Signer
	cred  identity.Credentials
}

func newPending(t *testing.T) *pendingSetup {
	t.Helper()
	now := time.Now().Truncate(time.Second)
	p := &pendingSetup{ca: testpki.NewRoot(t, "core CA", now), now: now, dir: filepath.Join(t.TempDir(), "state")}
	p.keys = []identity.ScopeSigningKey{scopeKey(t, "k1"), scopeKey(t, "k2")}
	key, cred := credsFrom(t, p.ca, now.Add(-time.Hour), p.keys...)
	var err error
	if p.store, err = identity.Save(p.dir, pendingURL, key, cred); err != nil {
		t.Fatal(err)
	}
	p.key, p.cred = credsFrom(t, p.ca, now, p.keys[0]) // the core retires a key
	return p
}

func (p *pendingSetup) save(t *testing.T) {
	t.Helper()
	if err := p.store.SaveRenewal(p.key, p.cred); err != nil {
		t.Fatal(err)
	}
}

// again is the store of a process that starts now.
func (p *pendingSetup) again(t *testing.T) *identity.Store {
	t.Helper()
	s, err := identity.Load(p.dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (p *pendingSetup) path(name string) string { return filepath.Join(p.dir, name) }

func ask(t *testing.T, s *identity.Store, want identity.Renewal, wantErr error) {
	t.Helper()
	got, _, err := s.SavedRenewal()
	if got != want || !errors.Is(err, wantErr) {
		t.Fatalf("saved renewal %v, %v; want %v, %v", got, err, want, wantErr)
	}
}

// TestARenewalIsSavedAndThenUsed: saving changes nothing of the identity in use,
// in memory and on disk; using it makes it the identity, with everything that
// came with it; and only then the saved file goes.
func TestARenewalIsSavedAndThenUsed(t *testing.T) {
	p := newPending(t)
	before := stateFiles(t, p.dir)
	old := p.store.NotBefore()
	ask(t, p.store, identity.NoRenewal, nil)
	p.save(t)
	after := stateFiles(t, p.dir)
	if len(after) != len(before)+1 || len(after[identity.PendingFile]) == 0 {
		t.Fatalf("files %v", slices.Sorted(maps.Keys(after)))
	}
	for n, b := range before {
		if !bytes.Equal(b, after[n]) {
			t.Errorf("%s was changed", n)
		}
	}
	if !p.store.NotBefore().Equal(old) || p.store.Generation() != 1 || !p.again(t).NotBefore().Equal(old) {
		t.Fatal("used already")
	}
	if got, leaf, err := p.store.SavedRenewal(); err != nil || got != identity.RenewalSaved || !leaf.NotBefore.Equal(p.now) {
		t.Fatalf("%v, %v", got, err)
	}
	if err := p.store.FlushRenewal(); err != nil {
		t.Fatal(err)
	}
	if err := p.store.DropRenewal(); err == nil {
		t.Fatal("dropped before it was used")
	}

	if err := p.store.UseRenewal(); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*identity.Store{p.store, p.again(t)} {
		if !s.NotBefore().Equal(p.now) || len(s.ScopeKeys()) != 1 || s.CollectorID() != "c1" || s.CoreURL() != pendingURL {
			t.Fatalf("%v, %v", s.NotBefore(), s.ScopeKeys())
		}
	}
	ask(t, p.store, identity.RenewalUsed, nil)
	if err := errors.Join(p.store.FlushIdentity(), p.store.DropRenewal()); err != nil {
		t.Fatal(err)
	}
	if got := slices.Sorted(maps.Keys(stateFiles(t, p.dir))); !slices.Equal(got, slices.Sorted(slices.Values(kept))) {
		t.Fatalf("files %v", got)
	}
	ask(t, p.store, identity.NoRenewal, nil)
}

// TestOnlyALaterRenewalIsUsed: a saved renewal that does not follow the identity
// on disk is deleted and never used, whoever put that identity there.
func TestOnlyALaterRenewalIsUsed(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, p *pendingSetup) (string, crypto.Signer, identity.Credentials){
		"an older version renewed later": func(t *testing.T, p *pendingSetup) (string, crypto.Signer, identity.Credentials) {
			k, c := credsFrom(t, p.ca, p.now.Add(time.Second), p.keys...)
			return pendingURL, k, c
		},
		"at the same second": func(t *testing.T, p *pendingSetup) (string, crypto.Signer, identity.Credentials) {
			k, c := credsFrom(t, p.ca, p.now, p.keys...)
			return pendingURL, k, c
		},
		"enrolled again": func(t *testing.T, p *pendingSetup) (string, crypto.Signer, identity.Credentials) {
			k, c := credsFrom(t, p.ca, p.now.Add(-time.Hour), p.keys...)
			c.CollectorID = "c2"
			return pendingURL, k, c
		},
		"another core": func(t *testing.T, p *pendingSetup) (string, crypto.Signer, identity.Credentials) {
			k, c := credsFrom(t, p.ca, p.now.Add(-time.Hour), p.keys...)
			return "https://other.example", k, c
		},
		"other scope keys are pinned": func(t *testing.T, p *pendingSetup) (string, crypto.Signer, identity.Credentials) {
			k, c := credsFrom(t, p.ca, p.now.Add(-time.Hour), scopeKey(t, "k1"))
			return pendingURL, k, c
		},
	} {
		for _, use := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, use %t", name, use), func(t *testing.T) {
				p := newPending(t)
				p.save(t)
				saved, err := os.ReadFile(p.path(identity.PendingFile))
				if err != nil {
					t.Fatal(err)
				}
				url, key, cred := change(t, p)
				if _, err := identity.Save(p.dir, url, key, cred); err != nil {
					t.Fatal(err)
				}
				// Save removes the file; an older version does not know it.
				if err := os.WriteFile(p.path(identity.PendingFile), saved, 0o600); err != nil { //nolint:gosec // the directory of the test
					t.Fatal(err)
				}
				before := stateFiles(t, p.dir)
				s := p.again(t)
				if use {
					if err := s.UseRenewal(); !errors.Is(err, identity.ErrRenewalDeleted) {
						t.Fatal(err)
					}
				} else {
					ask(t, s, identity.NoRenewal, identity.ErrRenewalDeleted)
				}
				delete(before, identity.PendingFile)
				if after := stateFiles(t, p.dir); !maps.EqualFunc(after, before, bytes.Equal) {
					t.Errorf("files %v", slices.Sorted(maps.Keys(after)))
				}
				if s.Generation() != 1 {
					t.Error("used")
				}
			})
		}
	}
}

// TestNothingIsDecidedWithoutTheIdentity: while identity.pem is missing or cannot
// be read, the saved renewal is kept, because it may be the only one the core
// still accepts. Then it is used.
func TestNothingIsDecidedWithoutTheIdentity(t *testing.T) {
	for name, content := range map[string][]byte{"missing": nil, "not readable": []byte("no identity")} {
		t.Run(name, func(t *testing.T) {
			p := newPending(t)
			p.save(t)
			at, aside := p.path("identity.pem"), filepath.Join(t.TempDir(), "aside")
			if err := os.Rename(at, aside); err != nil {
				t.Fatal(err)
			}
			if content != nil {
				if err := os.WriteFile(at, content, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			before := stateFiles(t, p.dir)
			for range 2 {
				ask(t, p.store, identity.NoRenewal, identity.ErrRenewalUndecided)
				if err := p.store.UseRenewal(); !errors.Is(err, identity.ErrRenewalUndecided) {
					t.Fatal(err)
				}
			}
			if after := stateFiles(t, p.dir); !maps.EqualFunc(after, before, bytes.Equal) || p.store.Generation() != 1 {
				t.Fatal("something was changed")
			}
			if err := os.Rename(aside, at); err != nil {
				t.Fatal(err)
			}
			ask(t, p.store, identity.RenewalSaved, nil)
			if err := p.store.UseRenewal(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestADamagedRenewalIsSetAside: every changed or missing byte is noticed, the
// identity stays, and the content of the file is not lost and not shown.
func TestADamagedRenewalIsSetAside(t *testing.T) {
	p := newPending(t)
	p.save(t)
	good, err := os.ReadFile(p.path(identity.PendingFile))
	if err != nil {
		t.Fatal(err)
	}
	bad := map[string][]byte{"empty": {}, "longer": append(slices.Clone(good), 'x')}
	for _, at := range []int{0, 9, 13, 16, 40, 60, len(good) / 2, len(good) - 1} {
		b := slices.Clone(good)
		b[at] ^= 1
		bad[fmt.Sprintf("byte %d", at)] = b
		bad[fmt.Sprintf("cut at %d", at)] = good[:at]
	}
	for name, b := range bad {
		if err := os.WriteFile(p.path(identity.PendingFile), b, 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err := p.store.SavedRenewal()
		if !errors.Is(err, identity.ErrRenewalDamaged) || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatalf("%s: %v", name, err)
		}
		if got, err := os.ReadFile(p.path(identity.DamagedFile)); err != nil || !bytes.Equal(got, b) {
			t.Fatalf("%s: set aside: %d bytes, %v", name, len(got), err)
		}
		if exists(t, p.path(identity.PendingFile)) || p.store.Generation() != 1 {
			t.Fatalf("%s: still there, or used", name)
		}
		ask(t, p.store, identity.NoRenewal, nil)
	}
	// The next renewal ends it: the file may hold a private key.
	p.save(t)
	if err := errors.Join(p.store.UseRenewal(), p.store.DropRenewal()); err != nil {
		t.Fatal(err)
	}
	if exists(t, p.path(identity.DamagedFile)) {
		t.Error("the damaged file stays for ever")
	}
}

// TestSaveRenewalChecks: what Replace refuses is not saved either, and nor is a
// certificate that could never be used.
func TestSaveRenewalChecks(t *testing.T) {
	p := newPending(t)
	other, _ := credsFrom(t, p.ca, p.now, p.keys...)
	id, keys := p.cred, p.cred
	id.CollectorID = "c2"
	keys.ScopeSigningKeys = []identity.ScopeSigningKey{scopeKey(t, "k3")}
	sameKey, same := credsFrom(t, p.ca, p.store.NotBefore(), p.keys...)
	for name, c := range map[string]struct {
		key  crypto.Signer
		cred identity.Credentials
		want string
	}{
		"another key":         {other, p.cred, "not for this collector's key"},
		"another collector":   {p.key, id, "renewed for collector c2"},
		"other scope keys":    {p.key, keys, "not pinned"},
		"issued not later":    {sameKey, same, "not issued later"},
		"without an id":       {p.key, identity.Credentials{}, "collector_id"},
		"without a ca bundle": {p.key, identity.Credentials{CollectorID: "c1", CertificateChain: p.cred.CertificateChain}, "ca_bundle"},
	} {
		if err := p.store.SaveRenewal(c.key, c.cred); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if exists(t, p.path(identity.PendingFile)) {
		t.Error("something was saved")
	}
}

// TestSavedRenewalKeepsTheMark: a mark that was set after the renewal was saved
// is in the identity afterwards.
func TestSavedRenewalKeepsTheMark(t *testing.T) {
	p := newPending(t)
	p.save(t)
	f, err := os.OpenFile(p.path("identity.pem"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString("-----BEGIN MEISCOPE METADATA-ONLY MODE-----\nAAAA\n-----END MEISCOPE METADATA-ONLY MODE-----\n")
	if err = errors.Join(err, f.Close(), p.store.UseRenewal()); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(p.path("identity.pem")); err != nil || !bytes.Contains(b, []byte("METADATA-ONLY")) {
		t.Fatalf("the mark is gone: %v", err)
	}
}

// TestCleanKnowsTheSavedRenewal: a temporary file of it can hold a private key.
func TestCleanKnowsTheSavedRenewal(t *testing.T) {
	p := newPending(t)
	p.save(t)
	left := filepath.Join(p.dir, strings.Replace(filepath.Base(leftBehind(t, p.dir)), "identity.pem", identity.PendingFile, 1))
	if err := os.WriteFile(left, []byte("private key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := identity.Clean(p.dir); err != nil {
		t.Fatal(err)
	}
	if exists(t, left) || !exists(t, p.path(identity.PendingFile)) {
		t.Error("the temporary file is there, or the saved one is gone")
	}
	if err := os.Remove(p.path(identity.PendingFile)); err != nil {
		t.Fatal(err)
	}
	if err := p.store.UseRenewal(); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("use without a file: %v", err)
	}
}

// TestFlushAsksTheSystem: for the saved file, and for each file of the identity.
// What the system answers for any of them is the result.
func TestFlushAsksTheSystem(t *testing.T) {
	p := newPending(t)
	p.save(t)
	for _, c := range []struct {
		name  string
		flush func() error
		files []string
	}{
		{"saved renewal", p.store.FlushRenewal, []string{identity.PendingFile}},
		{"identity", p.store.FlushIdentity, identityFiles},
	} {
		for _, bad := range append([]string{""}, c.files...) {
			var asked []string
			restore := identity.OnSync(func(name string) error {
				asked = append(asked, name)
				if name == bad {
					return fmt.Errorf("%w: %s", fsutil.ErrNotFlushed, name)
				}
				return nil
			})
			err := c.flush()
			restore()
			if !slices.Equal(slices.Sorted(slices.Values(asked)), slices.Sorted(slices.Values(c.files))) {
				t.Errorf("%s: asked for %v, want %v", c.name, asked, c.files)
			}
			if errors.Is(err, fsutil.ErrNotFlushed) != (bad != "") || bad != "" && !strings.Contains(err.Error(), bad) {
				t.Errorf("%s, %q not flushed: %v", c.name, bad, err)
			}
		}
	}
}

// TestEnrollingAgainRemovesASavedRenewal: it belongs to the identity before, and
// both files can hold a private key. A renewal does not touch them.
func TestEnrollingAgainRemovesASavedRenewal(t *testing.T) {
	p := newPending(t)
	p.save(t)
	if err := os.WriteFile(p.path(identity.DamagedFile), []byte("private key"), 0o600); err != nil {
		t.Fatal(err)
	}
	key, cred := credsFrom(t, p.ca, p.now.Add(-time.Minute), p.keys...)
	if err := p.store.Replace(key, cred); err != nil {
		t.Fatal(err)
	}
	if !exists(t, p.path(identity.PendingFile)) || !exists(t, p.path(identity.DamagedFile)) {
		t.Fatal("removed by a renewal")
	}
	if _, err := identity.Save(p.dir, pendingURL, key, cred); err != nil {
		t.Fatal(err)
	}
	if got := slices.Sorted(maps.Keys(stateFiles(t, p.dir))); !slices.Equal(got, slices.Sorted(slices.Values(kept))) {
		t.Fatalf("files %v", got)
	}
}
