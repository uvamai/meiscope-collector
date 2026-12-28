package identity_test

import (
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/testpki"
	"github.com/uvamai/meiscope-collector/internal/winsec"
	"github.com/uvamai/meiscope-collector/internal/winsec/winsectest"
)

const coreURL = "https://core.example"

func TestMain(m *testing.M) {
	winsectest.Main(m, winsectest.Funcs{
		"load": func(a []string) (string, error) {
			s, err := identity.Load(a[0])
			if err != nil {
				return "", err
			}
			return s.NotBefore().UTC().Format(time.RFC3339), nil
		},
		"mark": func(a []string) (string, error) {
			m, _, err := identity.ReadMark(a[0])
			return m.KeyID, err
		},
		// renew saves the key a[1] and the credentials a[2].
		"renew": func(a []string) (string, error) {
			s, err := identity.Load(a[0])
			if err != nil {
				return "", err
			}
			b, _ := pem.Decode([]byte(a[1]))
			if b == nil {
				return "", errors.New("no key")
			}
			key, err := x509.ParsePKCS8PrivateKey(b.Bytes)
			if err != nil {
				return "", err
			}
			var cred identity.Credentials
			if err := json.Unmarshal([]byte(a[2]), &cred); err != nil {
				return "", err
			}
			return "", s.Replace(key.(crypto.Signer), cred)
		},
	})
}

// winState is a state directory as an administrator makes it for the service.
func winState(t *testing.T) (state, base string) {
	t.Helper()
	base = winsectest.Dir(t)
	outer := filepath.Join(base, "outer")
	state = filepath.Join(outer, "state")
	if err := errors.Join(winsec.MakeDir(outer, winsec.ServiceReads), winsec.MakeDir(state, winsec.ServiceWrites)); err != nil {
		t.Fatal(err)
	}
	return state, base
}

// TestTheServiceUsesTheIdentityOfAnAdministrator: an administrator enrols, the
// service loads the identity and renews it, and commands take the renewal.
func TestTheServiceUsesTheIdentityOfAnAdministrator(t *testing.T) {
	state, base := winState(t)
	now := time.Now().UTC().Truncate(time.Second)
	ca := testpki.NewRoot(t, "core CA", now)
	k := scopeKey(t, "k1")
	first, second := now.Add(-50*time.Minute), now.Add(-time.Minute)
	key, cred := credsFrom(t, ca, first, k)
	r, err := identity.Reserve(state)
	if err != nil {
		t.Fatal(err)
	}
	s, err := r.Save(coreURL, key, cred)
	if err := errors.Join(err, r.Release()); err != nil {
		t.Fatal(err)
	}
	load := winsectest.Call{Do: "load", Args: []string{state}}
	key, cred = credsFrom(t, ca, second, k)
	got := winsectest.AsService(t, base, load, renew(t, state, key, cred), load)
	want := []winsectest.Result{{Out: first.Format(time.RFC3339)}, {}, {Out: second.Format(time.RFC3339)}}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("call %d: %+v, want %+v", i, got[i], want[i])
		}
	}
	if ok, err := s.Reload(); !ok || err != nil {
		t.Errorf("reload: %v, %v", ok, err)
	}
	root, err := winsec.OpenRoot(state, winsec.ServiceWrites)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	for _, n := range kept {
		f, err := winsec.Open(root, n, winsec.ServiceWrites)
		if err != nil {
			t.Errorf("%v (%s)", err, winsectest.Rights(t, filepath.Join(state, n)))
			continue
		}
		_ = f.Close()
	}
}

// renew is the call with which the service saves a renewal.
func renew(t *testing.T, state string, key crypto.Signer, cred identity.Credentials) winsectest.Call {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(cred)
	if err != nil {
		t.Fatal(err)
	}
	return winsectest.Call{Do: "renew", Args: []string{state, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), string(b)}}
}

// TestAdministratorAndServiceReadTheMark: a command that an administrator starts
// beside the installed service has to know the mode, also after the service has
// written the file.
func TestAdministratorAndServiceReadTheMark(t *testing.T) {
	state, base := winState(t)
	ca := testpki.NewRoot(t, "core CA", time.Now())
	k := scopeKey(t, "k1")
	key, cred := creds(t, ca, k)
	if _, err := identity.Save(state, coreURL, key, cred); err != nil {
		t.Fatal(err)
	}
	mark := winsectest.Call{Do: "mark", Args: []string{state}}
	both := func(when, want string) {
		t.Helper()
		if m, marked, err := identity.ReadMark(state); err != nil || m.KeyID != want || marked != (want != "") {
			t.Errorf("%s, the administrator: %+v, %v, %v (%s)", when, m, marked, err, winsectest.Rights(t, filepath.Join(state, "identity.pem")))
		}
		if got := winsectest.AsService(t, base, mark)[0]; got != (winsectest.Result{Out: want}) {
			t.Errorf("%s, the service: %+v", when, got)
		}
	}
	both("enrolled", "")

	d, err := statedir.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	b, _, err := d.Read("identity.pem", statedir.MaxSetup)
	if err != nil {
		t.Fatal(err)
	}
	if err := fsutil.Replace(d, "identity.pem", append(b, markOf(markJSON)...)); err != nil {
		t.Fatal(err)
	}
	both("marked", markKeyID)

	key, cred = creds(t, ca, k)
	if got := winsectest.AsService(t, base, renew(t, state, key, cred))[0]; got.Err != "" {
		t.Fatal(got.Err)
	}
	both("renewed by the service", markKeyID)
}

// TestFilesThatOthersCanUseAreNoIdentity: each file decides whom the collector
// trusts, so one that others can open is refused, and so is a link.
func TestFilesThatOthersCanUseAreNoIdentity(t *testing.T) {
	const ours = "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)"
	state, base := winState(t)
	key, cred := creds(t, testpki.NewRoot(t, "core CA", time.Now()), scopeKey(t, "k1"))
	s, err := identity.Save(state, coreURL, key, cred)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range identityFiles {
		at, elsewhere := filepath.Join(state, name), filepath.Join(base, name)
		b, err := os.ReadFile(at) //nolint:gosec // a path of the test
		if err != nil {
			t.Fatal(err)
		}
		winsectest.File(t, elsewhere, winsectest.Admin, string(b))
		rights := func(r string) func() { return func() { winsectest.File(t, at, r, string(b)) } }
		for what, plant := range map[string]func(){
			"everybody":  rights(winsectest.Loose),
			"users read": rights(ours + "(A;;FR;;;BU)"),
			"a person":   rights("O:S-1-5-21-1-2-3-1001G:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)"),
			"no list":    rights("O:BAG:SYD:NO_ACCESS_CONTROL"),
			"link": func() {
				if err := os.Symlink(elsewhere, at); err != nil {
					t.Fatal(err)
				}
			},
			"second name": func() {
				if err := os.Link(elsewhere, at); err != nil {
					t.Fatal(err)
				}
			},
		} {
			if err := os.Remove(at); err != nil {
				t.Fatal(err)
			}
			plant()
			_, loadErr := identity.Load(state)
			_, reloadErr := s.Reload()
			errs := map[string]error{"load": loadErr, "reload": reloadErr}
			if name == "identity.pem" {
				_, _, errs["mark"] = identity.ReadMark(state)
			}
			for how, err := range errs {
				if !errors.Is(err, statedir.ErrRefused) || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), "PRIVATE KEY") {
					t.Errorf("%s, %s, %s: %v", name, what, how, err)
				}
			}
		}
		if err := os.Remove(at); err != nil {
			t.Fatal(err)
		}
		winsectest.File(t, at, ours, string(b))
		if _, err := identity.Load(state); err != nil {
			t.Fatalf("%s, put back: %v", name, err)
		}
	}
}

// TestDirectoriesThatOthersCanUseHoldNoIdentity: also one behind a junction.
func TestDirectoriesThatOthersCanUseHoldNoIdentity(t *testing.T) {
	state, base := winState(t)
	ca := testpki.NewRoot(t, "core CA", time.Now())
	key, cred := creds(t, ca, scopeKey(t, "k1"))
	s, err := identity.Save(state, coreURL, key, cred)
	if err != nil {
		t.Fatal(err)
	}
	open, junction := filepath.Join(base, "open"), filepath.Join(base, "junction")
	winsectest.Mkdir(t, open, winsectest.Loose)
	winsectest.Junction(t, junction, state)
	before := winsectest.Rights(t, open)
	for _, dir := range []string{open, junction} {
		_, loadErr := identity.Load(dir)
		_, saveErr := identity.Save(dir, coreURL, key, cred)
		reserveErr := identity.CheckHandOver(dir)
		for what, err := range map[string]error{"load": loadErr, "save": saveErr, "reserve": reserveErr, "clean": identity.Clean(dir)} {
			if !errors.Is(err, statedir.ErrRefused) {
				t.Errorf("%s %s: %v", what, filepath.Base(dir), err)
			}
		}
		if reserveErr != nil && !strings.Contains(reserveErr.Error(), "The enrolment code was not used") {
			t.Errorf("%v", reserveErr)
		}
	}
	if entries, err := os.ReadDir(open); err != nil || len(entries) != 0 || winsectest.Rights(t, open) != before {
		t.Errorf("the open directory was changed: %v, %v", entries, err)
	}

	// The directory of an identity in use is moved away and a junction leads
	// to another one: a renewal is not written there.
	moved := state + "-moved"
	if err := os.Rename(state, moved); err != nil {
		t.Fatal(err)
	}
	winsectest.Junction(t, state, moved)
	if err := s.Replace(key, cred); !errors.Is(err, statedir.ErrRefused) {
		t.Errorf("renewal through a junction: %v", err)
	}
}

// TestRenewWhileAnotherProgramReads: a virus scanner has the file open for a
// moment and does not let others replace it.
func TestRenewWhileAnotherProgramReads(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	ca := testpki.NewRoot(t, "core CA", time.Now())
	k := scopeKey(t, "k1")
	key, cred := creds(t, ca, k)
	s, err := identity.Save(dir, coreURL, key, cred)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range identityFiles {
		release, err := winsectest.Hold(filepath.Join(dir, name), 1) // FILE_SHARE_READ
		if err != nil {
			t.Fatal(err)
		}
		time.AfterFunc(300*time.Millisecond, release)
		key, cred := creds(t, ca, k)
		if err := s.Replace(key, cred); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestDefaultDir: the place does not follow a variable that a user can set.
func TestDefaultDir(t *testing.T) {
	want := identity.DefaultDir()
	t.Setenv("ProgramData", t.TempDir())
	if got := identity.DefaultDir(); got != want || !strings.HasSuffix(got, `\ProgramData\Meiscope Collector\state`) {
		t.Errorf("%s, before %s", got, want)
	}
}

// TestFlushWhileOthersHoldTheFile: Windows cannot write out a file that somebody
// holds without sharing it. The two flushes say so, for each file.
func TestFlushWhileOthersHoldTheFile(t *testing.T) {
	p := newPending(t)
	p.save(t)
	for _, name := range append([]string{identity.PendingFile}, identityFiles...) {
		flush, other := p.store.FlushIdentity, p.store.FlushRenewal
		if name == identity.PendingFile {
			flush, other = other, flush
		}
		release, err := winsectest.Hold(p.path(name), 0)
		if err != nil {
			t.Fatal(err)
		}
		err, otherErr := flush(), other()
		release()
		if !errors.Is(err, fsutil.ErrNotFlushed) || !strings.Contains(err.Error(), name) || otherErr != nil {
			t.Errorf("%s is held: %v; the other flush: %v", name, err, otherErr)
		}
		if err := errors.Join(flush(), other()); err != nil {
			t.Errorf("%s is free: %v", name, err)
		}
	}
}

// TestSavedRenewalThatOthersCanUse: a saved renewal whose rights let others read
// or change it is not used, and nor is a link to one.
func TestSavedRenewalThatOthersCanUse(t *testing.T) {
	const ours = "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)"
	state, base := winState(t)
	now := time.Now().Truncate(time.Second)
	ca, k := testpki.NewRoot(t, "core CA", now), scopeKey(t, "k1")
	key, cred := credsFrom(t, ca, now.Add(-time.Hour), k)
	s, err := identity.Save(state, coreURL, key, cred)
	if err != nil {
		t.Fatal(err)
	}
	key, cred = credsFrom(t, ca, now, k)
	if err := s.SaveRenewal(key, cred); err != nil {
		t.Fatal(err)
	}
	at, elsewhere := filepath.Join(state, identity.PendingFile), filepath.Join(base, identity.PendingFile)
	b, err := os.ReadFile(at) //nolint:gosec // a path of the test
	if err != nil {
		t.Fatal(err)
	}
	winsectest.File(t, elsewhere, winsectest.Admin, string(b))
	if err := os.Remove(at); err != nil {
		t.Fatal(err)
	}
	for what, plant := range map[string]func(){
		"everybody":  func() { winsectest.File(t, at, winsectest.Loose, string(b)) },
		"users read": func() { winsectest.File(t, at, ours+"(A;;FR;;;BU)", string(b)) },
		"a person":   func() { winsectest.File(t, at, "O:S-1-5-21-1-2-3-1001G:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)", string(b)) },
		"link": func() {
			if err := os.Symlink(elsewhere, at); err != nil {
				t.Fatal(err)
			}
		},
	} {
		for how, try := range map[string]func() error{
			"look": func() error { _, _, err := s.SavedRenewal(); return err },
			"use":  s.UseRenewal,
		} {
			plant()
			if err := try(); !errors.Is(err, identity.ErrRenewalDamaged) || !errors.Is(err, statedir.ErrRefused) || strings.Contains(err.Error(), "PRIVATE") {
				t.Errorf("%s, %s: %v", what, how, err)
			}
			if exists(t, at) || s.Generation() != 1 {
				t.Errorf("%s, %s: still there, or used", what, how)
			}
		}
	}
	winsectest.File(t, at, ours, string(b)) // the same content with good rights
	if err := s.UseRenewal(); err != nil {
		t.Fatal(err)
	}
}
