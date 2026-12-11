package identity_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/testpki"
)

// scopeKey is a well-formed scope-signing key with a random public key.
func scopeKey(t *testing.T, id string) identity.ScopeSigningKey {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return identity.ScopeSigningKey{KeyID: id, PublicKey: base64.StdEncoding.EncodeToString(b)}
}

// creds are credentials for a fresh key from ca, carrying keys.
func creds(t *testing.T, ca *testpki.CA, keys ...identity.ScopeSigningKey) (crypto.Signer, identity.Credentials) {
	t.Helper()
	key, err := identity.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	leaf := testpki.Create(t, testpki.LeafTemplate("c1", time.Now().Add(-time.Minute), time.Hour), ca.Cert, key.Public(), ca.Key)
	return key, identity.Credentials{
		CollectorID: "c1", CertificateChain: testpki.PEM(leaf), CABundle: testpki.PEM(ca.Cert),
		ScopeSigningKeys: keys,
	}
}

// stateFiles reads every file of the state directory.
func stateFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Clean(filepath.Join(dir, e.Name())))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = b
	}
	return out
}

// A renewal may keep the pinned scope-signing keys or drop one of them,
// never add or replace one: it is authenticated only by TLS to the core,
// so it must not re-pin the keys that scopes are verified with (Sentinel
// High on collector #29). A refused renewal writes nothing.
func TestReplaceKeepsScopeKeysPinned(t *testing.T) {
	ca := testpki.NewRoot(t, "core CA", time.Now())
	a, b, c := scopeKey(t, "key-a"), scopeKey(t, "key-b"), scopeKey(t, "key-c")
	bSameIDOtherKey := scopeKey(t, "key-b")
	for _, tc := range []struct {
		name    string
		renewed []identity.ScopeSigningKey
		ok      bool
	}{
		{"same set", []identity.ScopeSigningKey{a, b}, true},
		{"same set, other order", []identity.ScopeSigningKey{b, a}, true},
		{"subset (a key retired)", []identity.ScopeSigningKey{a}, true},
		{"subset, the other key", []identity.ScopeSigningKey{b}, true},
		{"a key added", []identity.ScopeSigningKey{a, c}, false},
		{"fully replaced", []identity.ScopeSigningKey{c}, false},
		{"same key id, other public key", []identity.ScopeSigningKey{a, bSameIDOtherKey}, false},
		{"same public key, other key id", []identity.ScopeSigningKey{{KeyID: "key-z", PublicKey: a.PublicKey}}, false},
		{"empty", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			k0, c0 := creds(t, ca, a, b)
			s, err := identity.Save(dir, "https://core.example", k0, c0)
			if err != nil {
				t.Fatal(err)
			}
			before := stateFiles(t, dir)
			notAfter := s.NotAfter()

			k1, c1 := creds(t, ca, tc.renewed...)
			err = s.Replace(k1, c1)
			if tc.ok {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				if got := s.ScopeKeys(); !reflect.DeepEqual(got, tc.renewed) {
					t.Fatalf("pinned keys %v, want %v", got, tc.renewed)
				}
				return
			}
			if err == nil {
				t.Fatal("accepted")
			}
			if len(tc.renewed) > 0 && !errors.Is(err, identity.ErrScopeKeysChanged) {
				t.Fatalf("err %v, want ErrScopeKeysChanged", err)
			}
			for _, k := range append(tc.renewed, a, b) {
				if strings.Contains(err.Error(), k.PublicKey) {
					t.Fatal("the error carries key material")
				}
			}
			// The old identity is intact: in memory, on disk, and on reload.
			if got := s.ScopeKeys(); !reflect.DeepEqual(got, []identity.ScopeSigningKey{a, b}) {
				t.Fatalf("pinned keys changed to %v", got)
			}
			if !s.NotAfter().Equal(notAfter) {
				t.Fatal("the certificate changed")
			}
			after := stateFiles(t, dir)
			if len(after) != len(before) {
				t.Fatalf("state files %d, want %d", len(after), len(before))
			}
			for name, b0 := range before {
				if !bytes.Equal(after[name], b0) {
					t.Fatalf("%s changed", name)
				}
			}
			re, err := identity.Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			if got := re.ScopeKeys(); !reflect.DeepEqual(got, []identity.ScopeSigningKey{a, b}) {
				t.Fatalf("reloaded keys %v", got)
			}
		})
	}
}

// After a retired key, the next renewal cannot bring it back: the pinned
// set only ever shrinks.
func TestReplaceCannotReAddARetiredKey(t *testing.T) {
	ca := testpki.NewRoot(t, "core CA", time.Now())
	a, b := scopeKey(t, "key-a"), scopeKey(t, "key-b")
	k0, c0 := creds(t, ca, a, b)
	s, err := identity.Save(filepath.Join(t.TempDir(), "state"), "https://core.example", k0, c0)
	if err != nil {
		t.Fatal(err)
	}
	k1, c1 := creds(t, ca, a)
	if err := s.Replace(k1, c1); err != nil {
		t.Fatal(err)
	}
	k2, c2 := creds(t, ca, a, b)
	if err := s.Replace(k2, c2); !errors.Is(err, identity.ErrScopeKeysChanged) {
		t.Fatalf("re-added a retired key: %v", err)
	}
}

// Concurrent renewals are checked and written one at a time (Sentinel
// Low-1 on #31): a renewal that retires key-b and a stale one that keeps
// both must end with key-b retired, whichever runs first, and the identity
// in memory must be the one on disk.
func TestConcurrentReplaceIsOneCriticalSection(t *testing.T) {
	ca := testpki.NewRoot(t, "core CA", time.Now())
	a, b := scopeKey(t, "key-a"), scopeKey(t, "key-b")
	for i := range 100 {
		dir := filepath.Join(t.TempDir(), "state")
		k0, c0 := creds(t, ca, a, b)
		s, err := identity.Save(dir, "https://core.example", k0, c0)
		if err != nil {
			t.Fatal(err)
		}
		kRetire, cRetire := creds(t, ca, a)
		kKeep, cKeep := creds(t, ca, a, b)
		var wg sync.WaitGroup
		start := make(chan struct{})
		var errRetire, errKeep error
		wg.Add(2)
		go func() { defer wg.Done(); <-start; errRetire = s.Replace(kRetire, cRetire) }()
		go func() { defer wg.Done(); <-start; errKeep = s.Replace(kKeep, cKeep) }()
		close(start)
		wg.Wait()
		if errRetire != nil {
			t.Fatalf("run %d: retiring a key was refused: %v", i, errRetire)
		}
		if errKeep != nil && !errors.Is(errKeep, identity.ErrScopeKeysChanged) {
			t.Fatalf("run %d: keep-both failed otherwise: %v", i, errKeep)
		}
		if got := s.ScopeKeys(); !reflect.DeepEqual(got, []identity.ScopeSigningKey{a}) {
			t.Fatalf("run %d: pinned keys %v after both renewals, want only key-a (keep-both err %v)", i, got, errKeep)
		}
		re, err := identity.Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(re.ScopeKeys(), s.ScopeKeys()) || !re.NotAfter().Equal(s.NotAfter()) {
			t.Fatalf("run %d: the identity on disk is not the one in memory", i)
		}
		// Either order ends with the retiring renewal written last.
		pemBytes := stateFiles(t, dir)["identity.pem"]
		pair, err := tls.X509KeyPair(pemBytes, pemBytes)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		if !kRetire.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(leaf.PublicKey) {
			t.Fatalf("run %d: identity.pem is not the retiring renewal's", i)
		}
	}
}
