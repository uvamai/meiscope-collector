package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
)

// icacls changes the rights of a file of the test.
func icacls(t *testing.T, path string, args ...string) {
	t.Helper()
	if out, err := exec.CommandContext(t.Context(), "icacls", append([]string{path}, args...)...).CombinedOutput(); err != nil { //nolint:gosec // paths of the test
		t.Fatalf("icacls: %v: %s", err, out)
	}
}

// A token file that others can read or change, that has a second name, or that
// is reached through a link is refused before any request, and stays. The same
// file with the rights of the user's own folder enrols.
func TestEnrolTokenFileRights(t *testing.T) {
	const content, everyone = "mse1_rights\n", "*S-1-1-0"
	core := enroltest.NewCore(t)
	dir := t.TempDir()
	getenv := enrolEnv(core, dir)
	p, second := filepath.Join(dir, "token"), filepath.Join(dir, "second")
	link, junction := filepath.Join(dir, "link"), filepath.Join(dir, "junction")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	refused := func(path, want, advice string) {
		t.Helper()
		before := core.Requests("/collector/v1/enrol")
		_, _, err := runEnrol(t, getenv, "", "--token-file", path)
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), advice) || strings.Contains(err.Error(), strings.TrimSpace(content)) {
			t.Errorf("%s: %v, want %q, what to do, and no token", path, err, want)
		}
		if core.Requests("/collector/v1/enrol") != before {
			t.Errorf("%s: a request was sent", path)
		}
		if b, err := os.ReadFile(p); err != nil || string(b) != content { //nolint:gosec // a path of the test
			t.Errorf("%s: a refused file was changed: %q, %v", path, b, err)
		}
	}
	for _, right := range []string{"R", "W", "F"} {
		icacls(t, p, "/grant", everyone+":("+right+")")
		refused(p, "S-1-1-0", "ask for a new one")
		icacls(t, p, "/remove", everyone)
	}
	if err := os.Link(p, second); err != nil {
		t.Fatal(err)
	}
	refused(p, "2 names", "ask for a new one")
	if err := os.Remove(second); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	refused(link, "a link", "copy it to")
	if out, err := exec.CommandContext(t.Context(), "cmd", "/c", "mklink", "/J", junction, dir).CombinedOutput(); err != nil { //nolint:gosec // paths of the test
		t.Fatalf("mklink: %v: %s", err, out)
	}
	refused(filepath.Join(junction, "token"), "a link", "copy it to")
	if err := os.Remove(junction); err != nil {
		t.Fatal(err)
	}
	refused(`\\.\pipe\meiscope-test`, "not a full path", "copy it to")

	if _, errOut, err := runEnrol(t, getenv, "", "--token-file", p); err != nil {
		t.Fatalf("with the right rights: %v (%s)", err, errOut)
	}
}

// TestVaultUseChecksTheSetupOnWindows: everybody may read the admin's file,
// nobody else may change it, and a refusal names it once.
func TestVaultUseChecksTheSetupOnWindows(t *testing.T) {
	const everyone = "*S-1-1-0"
	h := newVaultHost(t, fullVault)
	icacls(t, h.setup, "/grant", everyone+":(R,W)")
	_, err := h.run("vault", "use", h.setup, "--remove-file-values")
	if err == nil || !strings.Contains(err.Error(), "S-1-1-0") || strings.Count(err.Error(), h.setup) != 1 {
		t.Errorf("everybody can change it: %v", err)
	}
	if _, installed := h.state(); installed {
		t.Error("a refused setup was installed")
	}
	icacls(t, h.setup, "/remove", everyone)
	icacls(t, h.setup, "/grant", everyone+":(R)")
	h.ok("vault", "use", h.setup, "--remove-file-values")
}
