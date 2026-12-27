package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/vault"
	"github.com/uvamai/meiscope-collector/internal/winsec"
	"github.com/uvamai/meiscope-collector/internal/winsec/winsectest"
)

// TestVaultUseInTheStateDirectory: the service can read what an administrator
// sets up with "credential vault use", and cannot change it.
func TestVaultUseInTheStateDirectory(t *testing.T) {
	h := newVaultHost(t, fullVault)
	outer := filepath.Join(winsectest.Dir(t), "outer")
	state := filepath.Join(outer, "state")
	if err := errors.Join(winsec.MakeDir(outer, winsec.ServiceReads), winsec.MakeDir(state, winsec.ServiceWrites)); err != nil {
		t.Fatal(err)
	}
	getenv := h.getenv
	h.getenv = func(k string) string {
		switch k {
		case envStateDir:
			return state
		case envCredentialFile:
			return filepath.Join(state, "credentials.age")
		}
		return getenv(k)
	}
	h.ok("set", "api_token")
	h.ok("vault", "use", h.setup, "--remove-file-values")
	root, err := winsec.OpenRoot(state, winsec.ServiceWrites)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	for _, name := range []string{vault.FileName, "credentials.age"} {
		f, err := winsec.Open(root, name, winsec.ServiceReads)
		if err != nil {
			t.Errorf("%v (%s)", err, winsectest.Rights(t, filepath.Join(state, name)))
			continue
		}
		_ = f.Close()
	}
	h.ok("vault", "off", "--yes")
	if _, err := os.Lstat(filepath.Join(state, vault.FileName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the setup is still there: %v", err)
	}
}
