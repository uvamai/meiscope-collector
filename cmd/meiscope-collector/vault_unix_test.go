//go:build !windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestRootGivesTheVaultSetupToTheService: the service reads what
// "sudo ... credential vault use" wrote, and the commands of root leave
// nothing of root's in its directory.
func TestRootGivesTheVaultSetupToTheService(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: run by the root step of the unit job in .github/workflows/pr.yml")
	}
	const serviceUser, serviceGroup = 61693, 61694
	h := newVaultHost(t, fullVault)
	state := filepath.Dir(h.installed)
	h.file.Path = filepath.Join(state, "credentials.age")
	getenv := h.getenv
	h.getenv = func(k string) string {
		if k == "MEISCOPE_CREDENTIAL_FILE" {
			return h.file.Path
		}
		return getenv(k)
	}
	if err := errors.Join(os.Mkdir(state, 0o700), os.Chown(state, serviceUser, serviceGroup)); err != nil {
		t.Fatal(err)
	}
	check := func(want int) {
		t.Helper()
		entries, err := os.ReadDir(state)
		if err != nil || len(entries) != want {
			t.Errorf("%v, %v, want %d files", entries, err, want)
		}
		for _, e := range entries {
			st, err := e.Info()
			if err != nil {
				t.Fatal(err)
			}
			if s := st.Sys().(*syscall.Stat_t); s.Uid != serviceUser || s.Gid != serviceGroup || st.Mode() != 0o600 {
				t.Errorf("%s: %d:%d %v", e.Name(), s.Uid, s.Gid, st.Mode())
			}
		}
	}
	h.ok("set", "api_token")
	h.ok("vault", "use", h.setup, "--remove-file-values")
	check(3) // the setup, the credential file and the lock
	h.ok("vault", "off", "--yes")
	check(2)
}

// TestVaultOffWithoutSudo: what is not to be seen is neither "no vault" nor a
// damaged setup, and nothing of it is changed.
func TestVaultOffWithoutSudo(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("no directory is closed to root")
	}
	h := newVaultHost(t, fullVault)
	h.ok("vault", "use", h.setup, "--remove-file-values")
	state := filepath.Dir(h.installed)
	if err := os.Chmod(state, 0); err != nil {
		t.Fatal(err)
	}
	h.wantErr("Run the command with sudo", "vault", "off", "--yes")
	if err := os.Chmod(state, 0o700); err != nil { //nolint:gosec // as it was
		t.Fatal(err)
	}
	if mark, installed := h.state(); mark == "" || !installed {
		t.Errorf("mark %q, installed %v", mark, installed)
	}
}
