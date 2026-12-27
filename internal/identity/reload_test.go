package identity_test

import (
	"crypto"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/testpki"
)

// credsFrom is creds with a certificate that is valid from the given time.
func credsFrom(t *testing.T, ca *testpki.CA, from time.Time, keys ...identity.ScopeSigningKey) (crypto.Signer, identity.Credentials) {
	t.Helper()
	k, cred := creds(t, ca, keys...)
	leaf := testpki.Create(t, testpki.LeafTemplate("c1", from, time.Hour), ca.Cert, k.Public(), ca.Key)
	cred.CertificateChain = testpki.PEM(leaf)
	return k, cred
}

// TestReloadTakesTheWholeRenewal: with a later certificate Reload also takes
// the CA bundle and the scope-signing keys saved with it: a key that the core
// has retired is not trusted any more. An earlier or equal certificate is no
// renewal, whatever comes with it.
func TestReloadTakesTheWholeRenewal(t *testing.T) {
	const url = "https://core.example"
	now := time.Now().Truncate(time.Second)
	ca, ca2 := testpki.NewRoot(t, "core CA", now), testpki.NewRoot(t, "core CA 2", now)
	k1, k2 := scopeKey(t, "k1"), scopeKey(t, "k2")
	for name, c := range map[string]struct {
		later time.Duration
		want  bool
	}{"a second later": {time.Second, true}, "the same start": {0, false}, "a second earlier": {-time.Second, false}} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			key, cred := credsFrom(t, ca, now.Add(-time.Minute), k1, k2)
			if _, err := identity.Save(dir, url, key, cred); err != nil {
				t.Fatal(err)
			}
			s, err := identity.Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			old, oldRoots, gen := s.Current()
			key, cred = credsFrom(t, ca2, now.Add(-time.Minute+c.later), k1)
			if _, err := identity.Save(dir, url, key, cred); err != nil {
				t.Fatal(err)
			}
			if ok, err := s.Reload(); ok != c.want || err != nil {
				t.Fatalf("Reload: %v, %v, want %v", ok, err, c.want)
			}
			cert, roots, g := s.Current()
			if got := !cert.Leaf.Equal(old.Leaf); got != c.want {
				t.Errorf("certificate taken: %t, want %t", got, c.want)
			}
			if got := !roots.Equal(oldRoots); got != c.want {
				t.Errorf("CA bundle taken: %t, want %t", got, c.want)
			}
			if got := slices.Equal(s.ScopeKeys(), []identity.ScopeSigningKey{k1}); got != c.want {
				t.Errorf("scope-signing keys taken: %t, want %t", got, c.want)
			}
			if got := g != gen; got != c.want {
				t.Errorf("generation changed: %t, want %t", got, c.want)
			}
		})
	}
}

// TestReloadWaitsForAReplace: a Reload that has read the files of a renewal
// this process is just saving waits for it, and then finds nothing new.
func TestReloadWaitsForAReplace(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ca, k1 := testpki.NewRoot(t, "core CA", now), scopeKey(t, "k1")
	key, cred := credsFrom(t, ca, now.Add(-time.Minute), k1)
	s, err := identity.Save(filepath.Join(t.TempDir(), "state"), "https://core.example", key, cred)
	if err != nil {
		t.Fatal(err)
	}
	gen := s.Generation()
	took := make(chan bool, 1)
	restore := identity.OnRename(func(_ *os.Root, name string) {
		if name != "identity.pem" {
			return
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			ok, err := s.Reload()
			if err != nil {
				t.Errorf("Reload: %v", err)
			}
			took <- ok
		}()
		select { // time enough for a Reload that does not wait
		case <-done:
		case <-time.After(300 * time.Millisecond):
		}
	})
	defer restore()
	key, cred = credsFrom(t, ca, now, k1)
	if err := s.Replace(key, cred); err != nil {
		t.Fatal(err)
	}
	if <-took || s.Generation() != gen+1 {
		t.Fatalf("the renewal was made current %d times, want once", s.Generation()-gen)
	}
}

// TestRenewWhileOthersLoad: a command loads the identity again and again
// while the service saves renewals. Neither stands in the way of the other.
func TestRenewWhileOthersLoad(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ca := testpki.NewRoot(t, "core CA", now)
	k := scopeKey(t, "k1")
	dir := filepath.Join(t.TempDir(), "state")
	key, cred := credsFrom(t, ca, now.Add(-50*time.Minute), k)
	s, err := identity.Save(dir, "https://core.example", key, cred)
	if err != nil {
		t.Fatal(err)
	}
	stop, loaded := make(chan struct{}), make(chan int)
	go func() {
		n := 0
		defer func() { loaded <- n }()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := identity.Load(dir); err != nil {
				t.Errorf("load: %v", err)
				return
			}
			n++
		}
	}()
	for i := range 40 {
		key, cred := credsFrom(t, ca, now.Add(time.Duration(i-59)*time.Second), k)
		if err := s.Replace(key, cred); err != nil {
			t.Errorf("renewal %d: %v", i, err)
			break
		}
	}
	close(stop)
	if n := <-loaded; n == 0 {
		t.Error("never loaded")
	}
}

// TestReloadDuringARenewal: identity.pem is read first, so Reload never takes
// the new certificate with an old file beside it. The new one gets its name at
// the moment when Reload reads one of the other files.
func TestReloadDuringARenewal(t *testing.T) {
	const url = "https://core.example"
	now := time.Now().Truncate(time.Second)
	ca := testpki.NewRoot(t, "core CA", now)
	k1, k2 := scopeKey(t, "k1"), scopeKey(t, "k2")
	for _, at := range []string{"ca.pem", "scope-keys.json", "identity.json"} {
		t.Run(at, func(t *testing.T) {
			base := t.TempDir()
			dir, next := filepath.Join(base, "state"), filepath.Join(base, "next")
			key, cred := credsFrom(t, ca, now.Add(-time.Minute), k1, k2)
			s, err := identity.Save(dir, url, key, cred)
			if err != nil {
				t.Fatal(err)
			}
			key, cred = credsFrom(t, ca, now, k1)
			if _, err := identity.Save(next, url, key, cred); err != nil {
				t.Fatal(err)
			}
			moved := 0
			restore := identity.OnRead(func(name string) {
				if name != at {
					return
				}
				moved++
				if err := os.Rename(filepath.Join(next, "identity.pem"), filepath.Join(dir, "identity.pem")); err != nil {
					t.Error(err)
				}
			})
			ok, err := s.Reload()
			restore()
			if ok || err != nil || moved != 1 {
				t.Errorf("%v, %v: it took the new certificate with the old %s (%d renewals)", ok, err, at, moved)
			}
			if ok, err := s.Reload(); !ok || err != nil {
				t.Errorf("the next Reload: %v, %v", ok, err)
			}
		})
	}
}
