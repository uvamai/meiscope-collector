//go:build linux || darwin

package identity_test

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/testpki"
)

// TestReloadDuringARenewalNeverMixesOldAndNew: the service saves a renewal
// while Reload reads. identity.pem is read first, so Reload finds either the
// old certificate, which it does not take, or the new one with everything
// that was written before it: never the new certificate with an old CA bundle
// or a scope-signing key that the core has retired (Sentinel C44-E1). A FIFO
// in place of one of the other files holds Reload at that file.
func TestReloadDuringARenewalNeverMixesOldAndNew(t *testing.T) {
	const url = "https://core.example"
	now := time.Now().Truncate(time.Second)
	ca := testpki.NewRoot(t, "core CA", now)
	k1, k2 := scopeKey(t, "k1"), scopeKey(t, "k2")
	for _, held := range []string{"ca.pem", "scope-keys.json", "identity.json"} {
		t.Run(held, func(t *testing.T) {
			base := t.TempDir()
			dir, next := filepath.Join(base, "state"), filepath.Join(base, "next")
			key, cred := credsFrom(t, ca, now.Add(-time.Minute), k1, k2)
			if _, err := identity.Save(dir, url, key, cred); err != nil {
				t.Fatal(err)
			}
			key, cred = credsFrom(t, ca, now, k1)
			if _, err := identity.Save(next, url, key, cred); err != nil {
				t.Fatal(err)
			}
			s, err := identity.Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			fifo := filepath.Join(dir, held)
			old := stateFiles(t, dir)[held]
			if err := errors.Join(os.Remove(fifo), syscall.Mkfifo(fifo, 0o600)); err != nil {
				t.Fatal(err)
			}
			type result struct {
				ok  bool
				err error
			}
			done := make(chan result, 1)
			go func() {
				ok, err := s.Reload()
				done <- result{ok, err}
			}()
			// Opens once Reload has opened the other end.
			opened := make(chan *os.File, 1)
			go func() {
				w, err := os.OpenFile(filepath.Clean(fifo), os.O_WRONLY, 0)
				if err != nil {
					t.Errorf("open the FIFO: %v", err)
				}
				opened <- w
			}()
			var w *os.File
			select {
			case w = <-opened:
			case r := <-done:
				t.Fatalf("Reload ended without reading %s: %+v", held, r)
			case <-time.After(10 * time.Second):
				t.Fatalf("Reload did not read %s", held)
			}
			// The renewal lands now; Reload still gets the old file.
			if err := os.Rename(filepath.Join(next, "identity.pem"), filepath.Join(dir, "identity.pem")); err != nil {
				t.Fatal(err)
			}
			_, err = w.Write(old)
			if err := errors.Join(err, w.Close()); err != nil {
				t.Fatal(err)
			}
			select {
			case r := <-done:
				if r.ok || r.err != nil {
					t.Fatalf("Reload: %v, %v: it took the new certificate with the old %s", r.ok, r.err, held)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("Reload did not return")
			}
		})
	}
}
