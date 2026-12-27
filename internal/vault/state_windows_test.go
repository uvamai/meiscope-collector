package vault

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/winsec"
	"github.com/uvamai/meiscope-collector/internal/winsec/winsectest"
)

func TestMain(m *testing.M) {
	winsectest.Main(m, winsectest.Funcs{
		"make":   func(a []string) (string, error) { return "", os.WriteFile(a[0], []byte(a[1]), 0o600) },
		"remove": func(a []string) (string, error) { return "", os.Remove(a[0]) },
		"load": func(a []string) (string, error) {
			_, err := Load(a[0], Env{})
			return "", err
		},
	})
}

// TestTheSetupInTheStateDirectory: the service reads the setup of an
// administrator, and does not use one that it could have written itself.
func TestTheSetupInTheStateDirectory(t *testing.T) {
	base := winsectest.Dir(t)
	outer := filepath.Join(base, "outer")
	state := filepath.Join(outer, "state")
	installed := filepath.Join(state, FileName)
	h := host{t: t, dir: state}
	h.must(errors.Join(winsec.MakeDir(outer, winsec.ServiceReads), winsec.MakeDir(state, winsec.ServiceWrites)))
	file := credential.FileSource{Path: filepath.Join(state, "credentials.age"), IdentityPath: filepath.Join(state, "credentials-key.txt")}
	h.must(credential.InitIdentity(file.IdentityPath))
	apply := func() error {
		d, err := statedir.Open(state)
		h.must(err)
		defer func() { _ = d.Close() }()
		return file.WithLock(t.Context(), true, func(l *credential.Locked) error {
			return Apply(d.ForSetup(), l, []byte(hashi), []string{"api_token"})
		})
	}

	made := winsectest.AsService(t, base, winsectest.Call{Do: "make", Args: []string{installed, hashi}}, winsectest.Call{Do: "load", Args: []string{state}})
	if made[0].Err != "" || made[1].Err == "" {
		t.Errorf("made by the service: %+v", made)
	}
	if _, err := Load(state, Env{}); !errors.Is(err, statedir.ErrRefused) {
		t.Errorf("made by the service, an administrator loads it: %v", err)
	}

	h.must(apply()) // in its place, not into it
	for i, r := range winsectest.AsService(t, base, winsectest.Call{Do: "load", Args: []string{state}}, winsectest.Call{Do: "remove", Args: []string{installed}}) {
		if (r.Err == "") != (i == 0) {
			t.Errorf("installed, call %d: %+v", i, r)
		}
	}

	// Somebody reads the setup while it is replaced.
	release, err := winsectest.Hold(installed, 1) // FILE_SHARE_READ
	h.must(err)
	time.AfterFunc(500*time.Millisecond, release)
	if err := apply(); err != nil {
		t.Errorf("replaced while it is read: %v", err)
	}
	if _, err := Load(state, Env{}); err != nil {
		t.Error(err)
	}
}
