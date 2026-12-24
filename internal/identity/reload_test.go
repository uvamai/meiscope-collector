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
// renewal, whatever comes with it (Sentinel C44-E1).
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
