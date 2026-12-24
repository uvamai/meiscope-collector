//go:build !windows

package main

import (
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
)

// envTestEnrolBase is set for the copy of the test binary that a root test
// starts without one capability: the directory that holds "state".
const envTestEnrolBase = "MEISCOPE_TEST_ENROL_BASE"

// enrolKeepsTheCode runs enrol on the state directory base/state and fails
// unless it stops, says that the code was not used, and asked the core
// nothing.
func enrolKeepsTheCode(t *testing.T, core *enroltest.Core, getenv func(string) string) {
	t.Helper()
	_, errOut, err := runEnrol(t, getenv, "", "--token", "mse1_handover_check")
	if err == nil || !strings.Contains(err.Error(), "The enrolment code was not used") {
		t.Fatalf("enrol: %v (%s), want an error that says the code was not used", err, errOut)
	}
	if n := core.Requests(enrol.EnrolPath); n != 0 {
		t.Fatalf("the core was asked %d times: the code was spent", n)
	}
}

// enrolWithoutCapability runs the calling test again as root without one
// capability, on a state directory of another user with the given mode, and
// checks that enrol keeps the code and leaves the directory as it was.
func enrolWithoutCapability(t *testing.T, capability string, mode os.FileMode) {
	t.Helper()
	if base := os.Getenv(envTestEnrolBase); base != "" {
		core := enroltest.NewCore(t)
		enrolKeepsTheCode(t, core, enrolEnv(core, base))
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root: run by the root step of the unit job in .github/workflows/pr.yml")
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
	if err := os.Chmod(state, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(state, 61693, 61694); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(setpriv, "--inh-caps=-"+capability, "--bounding-set=-"+capability, os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1") //nolint:gosec // the test binary itself
	cmd.Env = append(os.Environ(), envTestEnrolBase+"="+base)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if ents, err := os.ReadDir(state); err != nil || len(ents) != 0 {
		t.Fatalf("enrol left %v in the state directory (%v)", ents, err)
	}
	st, err := os.Stat(state)
	if err != nil {
		t.Fatal(err)
	}
	if s := st.Sys().(*syscall.Stat_t); st.Mode().Perm() != mode || s.Uid != 61693 || s.Gid != 61694 {
		t.Fatalf("the state directory is now %v, %d:%d", st.Mode().Perm(), s.Uid, s.Gid)
	}
}

// TestEnrolWithoutCAPCHOWNKeepsTheCode: root without CAP_CHOWN cannot give
// the identity to the owner of the state directory, so enrol stops before it
// redeems the code (Sentinel P40-10 on collector #40): the core is never
// asked and the code stays usable. Needs root and setpriv: the test runs
// itself again without the capability.
func TestEnrolWithoutCAPCHOWNKeepsTheCode(t *testing.T) {
	enrolWithoutCapability(t, "chown", 0o700)
}

// TestEnrolWithoutCAPFOWNERKeepsTheCode: root without CAP_FOWNER cannot make
// another user's directory owner-only. As above, the code is not spent
// (Sentinel C44-4 on collector #44).
func TestEnrolWithoutCAPFOWNERKeepsTheCode(t *testing.T) {
	enrolWithoutCapability(t, "fowner", 0o755)
}

// TestEnrolWithoutRootKeepsTheCode: any other user who cannot create the
// state directory, or does not own it, keeps the code too, and can enrol
// with that same code once the directory is right (Sentinel C44-4).
func TestEnrolWithoutRootKeepsTheCode(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into every directory")
	}
	t.Run("missing, in a directory that cannot be written", func(t *testing.T) {
		core := enroltest.NewCore(t)
		base := t.TempDir()
		parent := filepath.Join(base, "parent")
		if err := os.Mkdir(parent, 0o500); err != nil {
			t.Fatal(err)
		}
		own := enrolEnv(core, base)
		getenv := func(k string) string {
			if k == envStateDir {
				return filepath.Join(parent, "state")
			}
			return own(k)
		}
		enrolKeepsTheCode(t, core, getenv)
		if err := os.Chmod(parent, 0o700); err != nil { //nolint:gosec // a directory needs x
			t.Fatal(err)
		}
		if _, errOut, err := runEnrol(t, getenv, "", "--token", "mse1_handover_check"); err != nil {
			t.Fatalf("the same code afterwards: %v (%s)", err, errOut)
		}
	})
	t.Run("owned by root", func(t *testing.T) {
		const dir = "/usr" // root's, 0755, on every Unix; this user cannot change it
		st, err := os.Stat(dir)
		if err != nil || st.Mode().Perm() != 0o755 || st.Sys().(*syscall.Stat_t).Uid != 0 {
			t.Skipf("%s is not a 0755 directory of root (%v)", dir, err)
		}
		core := enroltest.NewCore(t)
		own := enrolEnv(core, t.TempDir())
		enrolKeepsTheCode(t, core, func(k string) string {
			if k == envStateDir {
				return dir
			}
			return own(k)
		})
	})
}

// TestEnrolKeepsTheCodeWhenTheIdentityCannotBeWritten: files in the state
// directory can be created but not filled, as on a full file system; a limit
// on the size of the files this process writes brings it about for real. The
// core is not asked, and the same code works once there is room (Sentinel
// C44-D1 on collector #44).
func TestEnrolKeepsTheCodeWhenTheIdentityCannotBeWritten(t *testing.T) {
	core := enroltest.NewCore(t)
	base := t.TempDir()
	getenv := enrolEnv(core, base)
	var before syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &before); err != nil {
		t.Fatal(err)
	}
	signal.Ignore(syscall.SIGXFSZ) // the write then fails with EFBIG instead
	defer signal.Reset(syscall.SIGXFSZ)
	small := before
	small.Cur = 512 // less than any identity file with a certificate in it
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &small); err != nil {
		t.Fatal(err)
	}
	restore := func() {
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &before); err != nil {
			t.Fatal(err)
		}
	}
	func() {
		defer restore()
		enrolKeepsTheCode(t, core, getenv)
	}()
	if ents, err := os.ReadDir(filepath.Join(base, "state")); err != nil || len(ents) != 0 {
		t.Fatalf("enrol left %v in the state directory (%v)", ents, err)
	}
	if _, errOut, err := runEnrol(t, getenv, "", "--token", "mse1_handover_check"); err != nil {
		t.Fatalf("the same code afterwards: %v (%s)", err, errOut)
	}
}
