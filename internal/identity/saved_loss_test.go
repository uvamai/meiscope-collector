package identity_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/identity"
)

// moment is what was on the disk at one time, and whether the core had seen the
// new certificate by then.
type moment struct {
	at    time.Time
	what  string
	files map[string][]byte
	used  bool
}

// watched are the files of an identity and of a saved renewal.
var watched = append([]string{identity.PendingFile}, identityFiles...)

func look(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, n := range watched { // not the lock, which Windows lets nobody read
		b, err := os.ReadFile(filepath.Join(dir, n)) //nolint:gosec // the directory of the test
		if err == nil {
			out[n] = b
		} else if !errors.Is(err, fs.ErrNotExist) {
			t.Error(err)
		}
	}
	return out
}

// afterLoss returns every state in which a power loss at moment i can leave the
// disk: a name that was changed in the last enrol.UseAfter has any of the states
// it had since then, each name by itself.
func afterLoss(all []moment, i int) []map[string][]byte {
	out := []map[string][]byte{{}}
	for _, name := range watched {
		var states [][]byte
		for j := i; j >= 0; j-- {
			if b := all[j].files[name]; !slices.ContainsFunc(states, func(s []byte) bool { return bytes.Equal(s, b) && (s == nil) == (b == nil) }) {
				states = append(states, b)
			}
			if all[i].at.Sub(all[j].at) >= enrol.UseAfter {
				break // this state and everything before it was safe by then
			}
		}
		var next []map[string][]byte
		for _, files := range out {
			for _, b := range states {
				f := maps.Clone(files)
				if b != nil {
					f[name] = b
				}
				next = append(next, f)
			}
		}
		out = next
	}
	return out
}

// TestPowerLossAroundASavedRenewal: whenever the power goes, the next start has
// an identity, and one that the core accepts: the new one if the core has seen
// it, because the core then refuses the old one.
func TestPowerLossAroundASavedRenewal(t *testing.T) {
	core := enroltest.NewCore(t)
	retired := scopeKey(t, "retired")
	core.SetIssuedScopeKeys(append(core.ScopeKeys(), retired)...)
	store, dir := enrolled(t, core)
	core.SetIssuedScopeKeys(core.ScopeKeys()...) // a file beside identity.pem changes too
	clk := clock.NewFake(time.Now())
	renewer := func(s *identity.Store) *enrol.Renewer {
		cl, err := enrol.New(core.URL, &http.Client{Timeout: 10 * time.Second, Transport: s.Transport(core.Transport())}, "test")
		if err != nil {
			t.Fatal(err)
		}
		return &enrol.Renewer{Store: s, Client: cl, Clock: clk, SaveFirst: true}
	}
	core.SetNow(clk.Now)
	old := store.NotBefore()
	clk.Advance(time.Hour) // the old files are safe

	var all []moment
	used := false
	add := func(what string) {
		all = append(all, moment{clk.Now(), what, look(t, dir), used})
	}
	add("before")
	clk.Advance(store.RenewAt().Sub(clk.Now()))
	restore := identity.OnRename(func(_ *os.Root, name string) {
		add("renamed " + name)
		if exists(t, filepath.Join(dir, enrol.RenewalReserveFile)) {
			t.Errorf("the reserve takes room while %s is written", name)
		}
	})
	defer restore()
	r := renewer(store)
	for i := 0; i < 20 && (len(all) < 3 || all[len(all)-1].files[identity.PendingFile] != nil); i++ {
		if _, err := r.Step(context.Background()); err != nil {
			t.Fatal(err)
		}
		add("after a step")
		if store.Generation() > 1 { // the first call follows at once
			used = true
			add("after a call")
		}
		clk.Advance(enrol.UseAfter / 3)
	}
	restore()
	if !used || all[len(all)-1].files[identity.PendingFile] != nil {
		t.Fatal("the renewal did not come to its end")
	}

	losses, waited := 0, 0
	for i, m := range all {
		for n, files := range afterLoss(all, i) {
			losses++
			what := fmt.Sprintf("moment %d (%s), loss %d, on disk %v", i, m.what, n, slices.Sorted(maps.Keys(files)))
			at := filepath.Join(t.TempDir(), "state")
			if err := os.Mkdir(at, 0o700); err != nil {
				t.Fatal(err)
			}
			for name, b := range files {
				if err := os.WriteFile(filepath.Join(at, name), b, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			s, err := identity.Load(at)
			if err != nil {
				t.Fatalf("%s: %v", what, err)
			}
			sleeps, asked := len(clk.Sleeps()), core.Requests(enrol.CertificatePath)
			r := renewer(s)
			r.Settle(context.Background())
			waited += len(clk.Sleeps()) - sleeps
			if m.used && !s.NotBefore().After(old) {
				t.Fatalf("%s: the core has seen the new certificate, and the collector uses the old one", what)
			}
			if core.Requests(enrol.CertificatePath) != asked {
				t.Fatalf("%s: a second renewal", what)
			}
			// What is in use and on the disk belongs together: with the new
			// certificate the retired key is not trusted any more.
			n, err := identity.Load(at)
			if err != nil || !n.NotBefore().Equal(s.NotBefore()) {
				t.Fatalf("%s: afterwards: %v", what, err)
			}
			for _, st := range []*identity.Store{s, n} {
				if st.NotBefore().After(old) && len(st.ScopeKeys()) != 1 {
					t.Fatalf("%s: the new certificate with the old scope keys", what)
				}
			}
		}
	}
	if losses < 40 || waited == 0 {
		t.Fatalf("%d losses, %d of them with a saved renewal", losses, waited)
	}
	t.Logf("%d moments, %d losses, %d with a wait", len(all), losses, waited)

	// The same without the saved file shows what it is for.
	if err := lostWithoutIt(all, old, t); err == nil {
		t.Error("nothing is lost without the saved file, so this test shows nothing")
	}
}

func lostWithoutIt(all []moment, old time.Time, t *testing.T) error {
	t.Helper()
	for i, m := range all {
		for _, files := range afterLoss(all, i) {
			delete(files, identity.PendingFile)
			at := t.TempDir()
			for name, b := range files {
				if err := os.WriteFile(filepath.Join(at, name), b, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if s, err := identity.Load(at); m.used && (err != nil || !s.NotBefore().After(old)) {
				return errors.New("lost")
			}
		}
	}
	return nil
}
