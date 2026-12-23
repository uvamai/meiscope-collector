//go:build !windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
)

// TestEnrolWithoutCAPCHOWNKeepsTheCode: root without CAP_CHOWN cannot give
// the identity to the owner of the state directory, so enrol stops before it
// redeems the code (Sentinel P40-10 on collector #40): the core is never
// asked and the code stays usable. Needs root and setpriv: the test runs
// itself again without the capability.
func TestEnrolWithoutCAPCHOWNKeepsTheCode(t *testing.T) {
	if base := os.Getenv("MEISCOPE_TEST_ENROL_BASE"); base != "" {
		core := enroltest.NewCore(t)
		_, errOut, err := runEnrol(t, enrolEnv(core, base), "", "--token", "mse1_handover_check")
		if err == nil || !strings.Contains(err.Error(), "The enrolment code was not used") {
			t.Fatalf("enrol without CAP_CHOWN: %v (%s), want the hand-over error", err, errOut)
		}
		if n := core.Requests(enrol.EnrolPath); n != 0 {
			t.Fatalf("the core was asked %d times: the code was spent", n)
		}
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	setpriv, err := exec.LookPath("setpriv")
	if err != nil {
		t.Skip("needs setpriv (util-linux)")
	}
	base := t.TempDir()
	state := filepath.Join(base, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(state, 61693, 61694); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(setpriv, "--inh-caps=-chown", "--bounding-set=-chown", os.Args[0], "-test.run=^TestEnrolWithoutCAPCHOWNKeepsTheCode$", "-test.count=1") //nolint:gosec // the test binary itself
	cmd.Env = append(os.Environ(), "MEISCOPE_TEST_ENROL_BASE="+base)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if ents, err := os.ReadDir(state); err != nil || len(ents) != 0 {
		t.Fatalf("enrol left %v in the state directory (%v)", ents, err)
	}
}
