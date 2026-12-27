package vault

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/testpki"
)

// TestOnlyTheAdminMayWriteTheSetup: the setup says where the sign-in secret is
// sent, and the CA who is trusted there.
func TestOnlyTheAdminMayWriteTheSetup(t *testing.T) {
	const everyone = "*S-1-1-0"
	dir := t.TempDir()
	setup, ca := filepath.Join(dir, "my.json"), filepath.Join(dir, "ca.pem")
	name, err := json.Marshal(ca)
	h := host{t: t, dir: dir}
	h.must(err)
	h.must(os.WriteFile(setup, []byte(strings.Replace(hashi, `"role_id"`, `"ca_file":`+string(name)+`,"role_id"`, 1)), 0o600))
	h.must(os.WriteFile(ca, []byte(testpki.PEM(testpki.NewRoot(t, "vault", time.Now()).Cert)), 0o600))
	icacls := func(args ...string) {
		t.Helper()
		if out, err := exec.CommandContext(t.Context(), "icacls", args...).CombinedOutput(); err != nil { //nolint:gosec // paths of the test
			t.Fatalf("icacls: %v: %s", err, out)
		}
	}
	use := func() error {
		c, err := ReadFile(setup, Env{})
		if err == nil {
			_, err = c.Install(dir, Env{})
		}
		return err
	}
	for _, path := range []string{setup, ca} {
		// Read, write, append, delete, change rights, take over.
		for right, refused := range map[string]bool{"R": false, "RX": false, "WD": true, "AD": true, "D": true, "WDAC": true, "WO": true, "F": true} {
			icacls(path, "/grant", everyone+":("+right+")")
			if err := use(); (err != nil) != refused || refused && (!strings.Contains(err.Error(), "S-1-1-0") || !strings.Contains(err.Error(), "Check its content")) {
				t.Errorf("%s, everybody has %s: %v", filepath.Base(path), right, err)
			}
			icacls(path, "/remove", everyone)
		}
	}
	h.must(use())
	h.must(os.Link(setup, filepath.Join(dir, "second")))
	if err := use(); err == nil || !strings.Contains(err.Error(), "2 names") {
		t.Errorf("a second name: %v", err)
	}
	if _, err := ReadFile(`\\.\pipe\meiscope-test`, Env{}); err == nil || !strings.Contains(err.Error(), "not a full path") {
		t.Errorf("a pipe: %v", err)
	}
}
