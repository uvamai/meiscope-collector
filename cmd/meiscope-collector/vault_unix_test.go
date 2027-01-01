//go:build !windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/clock"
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

// TestRootSetsUpCredentialsForTheService: without any setting, what root stores
// is where the service looks, and belongs to it.
func TestRootSetsUpCredentialsForTheService(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: run by the root step of the unit job in .github/workflows/pr.yml")
	}
	const serviceUser, serviceGroup = 61693, 61694
	state, call := defaultStore(t)
	if err := errors.Join(os.Mkdir(state, 0o700), os.Chown(state, serviceUser, serviceGroup)); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][]string{{"init"}, {"set", "api_token"}} {
		if _, err := call("v1\n", c...); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"credentials.age", "credentials-key.txt", "credentials.lock"} {
		st, err := os.Lstat(filepath.Join(state, name))
		if err != nil {
			t.Fatal(err)
		}
		if s := st.Sys().(*syscall.Stat_t); s.Uid != serviceUser || s.Gid != serviceGroup || st.Mode() != 0o600 {
			t.Errorf("%s: %d:%d %v", name, s.Uid, s.Gid, st.Mode())
		}
	}
	if out, err := call("", "list"); err != nil || strings.TrimSpace(out) != "file   api_token" {
		t.Errorf("list as root: %v, %q", err, out)
	}
}

// TestRootSetsUpTheModeForTheService: what "sudo ... privacy init" writes, and then
// rotate and disable, belongs to the service, which could not read its key otherwise.
// What "privacy export" writes belongs to root, and the service cannot read it.
func TestRootSetsUpTheModeForTheService(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: run by the root step of the unit job in .github/workflows/pr.yml")
	}
	const serviceUser, serviceGroup = 61693, 61694
	offerMode(t)
	dir := newEnrolledFixture(t, clock.System{}, 0).dir
	if err := os.Chown(dir, serviceUser, serviceGroup); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(dir, "*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if err := os.Chown(f, serviceUser, serviceGroup); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{"init"}, {"rotate", newNames}, {"disable", clearNames}} {
		if _, err := privacyRun(t, map[string]string{envStateDir: dir}, nil, args...); err != nil {
			t.Fatalf("%s: %v", args[0], err)
		}
		if (markIn(t, dir) == "") != (args[0] == "disable") {
			t.Errorf("%s: mark %q", args[0], markIn(t, dir))
		}
		if args[0] != "disable" {
			file := filepath.Join(t.TempDir(), "key")
			if _, err := exportTo(t, map[string]string{envStateDir: dir}, file); err != nil {
				t.Fatal(err)
			}
			st, err := os.Stat(file)
			if err != nil {
				t.Fatal(err)
			}
			if s := st.Sys().(*syscall.Stat_t); s.Uid != 0 || st.Mode() != 0o600 || contentOf(t, file) != storedKey(t, dir).Text()+"\n" {
				t.Errorf("%s: the exported file: %d %v", args[0], s.Uid, st.Mode())
			}
			if out, err := privacyRun(t, map[string]string{envStateDir: dir, envPrivacyMode: modeMetadataOnly}, nil, "status"); err != nil || !strings.HasPrefix(out, "Mode: metadata-only, host names are sent as hashes") {
				t.Errorf("%s: status: %v, %s", args[0], err, out)
			}
		}
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) < 9 { // four files of the identity, two for the key, three locks
			t.Errorf("%s: %v, %v", args[0], entries, err)
		}
		for _, e := range entries {
			st, err := e.Info()
			if err != nil {
				t.Fatal(err)
			}
			if s := st.Sys().(*syscall.Stat_t); s.Uid != serviceUser || s.Gid != serviceGroup || st.Mode() != 0o600 {
				t.Errorf("%s: %s: %d:%d %v", args[0], e.Name(), s.Uid, s.Gid, st.Mode())
			}
		}
	}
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

// TestVaultUseNamesTheSetupOnce: every refusal of the admin's file says which
// file, and not twice in a row.
func TestVaultUseNamesTheSetupOnce(t *testing.T) {
	h := newVaultHost(t, fullVault)
	refused := func(want string, times int) {
		t.Helper()
		_, err := h.run("vault", "use", h.setup, "--remove-file-values")
		if err == nil || !strings.Contains(err.Error(), want) || strings.Count(err.Error(), h.setup) != times || strings.Contains(err.Error(), h.setup+": "+h.setup) {
			t.Errorf("%v, want %q and the file %d times", err, want, times)
		}
	}
	if err := os.Chmod(h.setup, 0o666); err != nil { //nolint:gosec // the mode that is refused
		t.Fatal(err)
	}
	refused(h.setup+" can be changed by group or others (mode 0666)", 2) // the second time in the command to run
	if err := os.Chmod(h.setup, 0o600); err != nil {
		t.Fatal(err)
	}
	h.write(strings.Replace(testSetup, "https:", "http:", 1))
	refused(h.setup+": ", 1)
	h.write("{")
	refused(h.setup+": not valid JSON", 1)
	if err := os.Remove(h.setup); err != nil {
		t.Fatal(err)
	}
	refused("no such file", 1)
	h.write(testSetup)
	h.ok("vault", "use", h.setup, "--remove-file-values")
}
