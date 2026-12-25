//go:build !windows

package vault

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/testpki"
)

// TestReadFileDoesNotWaitForAPipe: opening a pipe that nobody writes to would
// stop every command of the collector.
func TestReadFileDoesNotWaitForAPipe(t *testing.T) {
	p := filepath.Join(t.TempDir(), FileName)
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := ReadFile(p, Env{}); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting for the pipe")
	}
}

// TestAClosedStateDirectory: the service's directory is closed to other users.
// An admin without sudo is told so, not that a setup is damaged, and without a
// vault a value of a file of their own is used as ever.
func TestAClosedStateDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("no directory is closed to root")
	}
	parent := t.TempDir()
	closed := filepath.Join(parent, "state")
	h := newHost(t)
	h.set("api_token", "mine")
	h.must(os.Mkdir(closed, 0o700))
	h.must(os.WriteFile(filepath.Join(closed, FileName), []byte(hashi), 0o600))
	h.must(os.Chmod(closed, 0))
	defer func() { h.must(os.Chmod(closed, 0o700)) }() //nolint:gosec // so that it can be removed
	with := Open(closed, Env{}, &h.file, nil, nil)
	without := Open(closed, Env{}, nil, credential.None{}, nil)
	for what, got := range map[string][2]string{
		"value in the file":    {get(with, "api_token"), "mine"},
		"no value in the file": {get(with, "no_token"), "no access"},
		"no credential file":   {get(without, "api_token"), "no access"},
	} {
		if got[0] != got[1] {
			t.Errorf("%s: %q, want %q", what, got[0], got[1])
		}
	}
	_, err := without.Get(t.Context(), "api_token")
	if err == nil || !strings.Contains(err.Error(), "sudo") || strings.Contains(err.Error(), "damaged") || strings.Contains(err.Error(), "vault use") {
		t.Errorf("%v", err)
	}
	h.mark()
	if got := get(Open(closed, Env{}, &h.file, nil, nil), "api_token"); got != "no access" {
		t.Errorf("marked name: %q", got)
	}
}

// TestOnlyTheAdminMayWriteTheSetup: the setup says where the sign-in secret is
// sent, and the CA who is trusted there.
func TestOnlyTheAdminMayWriteTheSetup(t *testing.T) {
	dir := t.TempDir()
	setup, ca := filepath.Join(dir, "my.json"), filepath.Join(dir, "ca.pem")
	name, _ := json.Marshal(ca)
	h := host{t: t, dir: dir}
	h.must(os.WriteFile(setup, []byte(strings.Replace(hashi, `"role_id"`, `"ca_file":`+string(name)+`,"role_id"`, 1)), 0o600))
	h.must(os.WriteFile(ca, []byte(testpki.PEM(testpki.NewRoot(t, "vault", time.Now()).Cert)), 0o600))
	use := func() error {
		c, err := ReadFile(setup, Env{})
		if err == nil {
			_, err = c.Install(dir, Env{})
		}
		return err
	}
	for _, path := range []string{setup, ca} {
		for mode, refused := range map[os.FileMode]bool{0o600: false, 0o644: false, 0o620: true, 0o602: true, 0o666: true} {
			h.must(os.Chmod(path, mode))
			if err := use(); (err != nil) != refused || refused && !strings.Contains(err.Error(), "chmod go-w "+path) {
				t.Errorf("%s with mode %o: %v", filepath.Base(path), mode, err)
			}
		}
		h.must(os.Chmod(path, 0o600))
		if os.Geteuid() == 0 {
			h.must(os.Chown(path, 4711, 0))
			if err := use(); err == nil || !strings.Contains(err.Error(), "belongs to uid 4711") {
				t.Errorf("%s of another user: %v", filepath.Base(path), err)
			}
			h.must(os.Chown(path, 0, 0))
		}
	}
	if err := use(); err != nil {
		t.Error(err)
	}
}
