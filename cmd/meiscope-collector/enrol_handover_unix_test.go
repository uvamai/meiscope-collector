//go:build !windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"unicode"

	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/statedir"
)

// envTestEnrolBase is set for the copy of the test binary that a root test
// starts without one capability: the directory that holds "state".
const envTestEnrolBase = "MEISCOPE_TEST_ENROL_BASE"

// enrolKeepsTheCode runs enrol on the state directory base/state and fails
// unless it stops, says that the code was not used, and asked the core
// nothing. It returns the error.
func enrolKeepsTheCode(t *testing.T, core *enroltest.Core, getenv func(string) string) error {
	t.Helper()
	_, errOut, err := runEnrol(t, getenv, "", "--token", "mse1_handover_check")
	if err == nil || !strings.Contains(err.Error(), "The enrolment code was not used") {
		t.Fatalf("enrol: %v (%s), want an error that says the code was not used", err, errOut)
	}
	if n := core.Requests(enrol.EnrolPath); n != 0 {
		t.Fatalf("the core was asked %d times: the code was spent", n)
	}
	return err
}

// enrolWithoutCapability runs the calling test again as root without one
// capability, on a state directory of another user with the given mode, and
// checks that enrol keeps the code and leaves the directory as it was.
func enrolWithoutCapability(t *testing.T, capability string, mode os.FileMode) {
	t.Helper()
	if base := os.Getenv(envTestEnrolBase); base != "" {
		core := enroltest.NewCore(t)
		_ = enrolKeepsTheCode(t, core, enrolEnv(core, base))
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
		_ = enrolKeepsTheCode(t, core, getenv)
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
		_ = enrolKeepsTheCode(t, core, func(k string) string {
			if k == envStateDir {
				return dir
			}
			return own(k)
		})
	})
}

// envTestFileLimit is set for the copy of the test binary that runs with a
// limit on the size of its files.
const envTestFileLimit = "MEISCOPE_TEST_FILE_LIMIT"

// TestEnrolKeepsTheCodeWhenTheIdentityCannotBeWritten: files in the state
// directory can be created but not filled, as on a full file system; a limit
// on the size of the files a process writes brings it about for real. The
// core is not asked, and the same code works once there is room (Sentinel
// C44-D1 on collector #44).
//
// The test runs itself again in a child process: the limit holds for a whole
// process, and SIGXFSZ, once ignored, stays ignored in it even after
// signal.Reset (Sentinel C44-E6).
func TestEnrolKeepsTheCodeWhenTheIdentityCannotBeWritten(t *testing.T) {
	if os.Getenv(envTestFileLimit) == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1", "-test.v") //nolint:gosec // the test binary itself
		cmd.Env = append(os.Environ(), envTestFileLimit+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()+" ") {
			t.Fatalf("with a limit on the file size: %v\n%s", err, out)
		}
		return
	}
	core := enroltest.NewCore(t)
	base := t.TempDir()
	getenv := enrolEnv(core, base)
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		t.Fatal(err)
	}
	signal.Ignore(syscall.SIGXFSZ) // the write then fails with EFBIG instead
	before := limit.Cur
	limit.Cur = 512 // less than any identity file with a certificate in it
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		t.Fatal(err)
	}
	if err := enrolKeepsTheCode(t, core, getenv); !errors.Is(err, syscall.EFBIG) {
		t.Fatalf("enrol: %v, want EFBIG from the limit", err)
	}
	limit.Cur = before
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		t.Fatal(err)
	}
	if ents, err := os.ReadDir(filepath.Join(base, "state")); err != nil || len(ents) != 0 {
		t.Fatalf("enrol left %v in the state directory (%v)", ents, err)
	}
	if _, errOut, err := runEnrol(t, getenv, "", "--token", "mse1_handover_check"); err != nil {
		t.Fatalf("the same code afterwards: %v (%s)", err, errOut)
	}
}

// stateLayout makes base/state with the given entries (a trailing slash
// makes a directory) and mode.
func stateLayout(t *testing.T, base string, mode os.FileMode, entries ...string) string {
	t.Helper()
	dir := filepath.Join(base, "state")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		var err error
		if strings.HasSuffix(e, "/") {
			err = os.MkdirAll(filepath.Join(dir, e), 0o700)
		} else {
			err = os.WriteFile(filepath.Join(dir, e), []byte("x"), 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, mode); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestEnrolRefusesASharedStateDirectory: MEISCOPE_STATE_DIR set by mistake
// to a directory that other programs use. enrol would make it 0700, which as
// root breaks the host, so it stops before that and keeps the code (Sentinel
// C44-D2 on collector #44).
//
// The error shows an entry of that directory, whose name anybody may have
// chosen, on the terminal of the person who enrols, often root: a name with
// control characters is escaped (Sentinel C44-E2).
func TestEnrolRefusesASharedStateDirectory(t *testing.T) {
	const hostile = "a\x1b]0;x\a\x1b[2J\n2026 forged \u202ez"
	type layout struct {
		mode    os.FileMode
		entries []string
		env     map[string]string // setting -> path below the test's directory
	}
	cases := map[string]layout{
		"like /tmp":                     {0o777 | os.ModeSticky, []string{"systemd-private-1/", "x.sock"}, nil},
		"like an empty /tmp":            {0o777 | os.ModeSticky, nil, nil},
		"like /var/lib":                 {0o755, []string{"dpkg/", "systemd/", "meiscope-collector/"}, nil},
		"one foreign entry among ours":  {0o755, []string{"ct-state.json", "lost+found/", "postgresql/"}, nil},
		"owner-only but sticky":         {0o700 | os.ModeSticky, nil, nil},
		"a name that only starts alike": {0o755, []string{"ca.pem.d/"}, nil},
		"a group's setgid directory":    {0o770 | os.ModeSetgid, []string{"project/"}, nil},
		"a Kubernetes volume, shared":   {0o775 | os.ModeSetgid, []string{"lost+found/", "ct-state.json", "other-app/"}, nil},
		"a hostile entry name":          {0o755, []string{hostile}, nil},
		// A setting speaks for the entry it names, not for the rest.
		"a setting names another entry":   {0o755, []string{"buf/", "project/"}, map[string]string{"MEISCOPE_BUFFER_DIR": "state/buf"}},
		"a setting names the same, below": {0o755, []string{"buf/", "project/"}, map[string]string{"MEISCOPE_BUFFER_DIR": "state/buf/project"}},
		"a setting names it, elsewhere":   {0o755, []string{"project/"}, map[string]string{"MEISCOPE_BUFFER_DIR": "elsewhere/project"}},
		"a setting names the directory":   {0o755, []string{"project/"}, map[string]string{"MEISCOPE_BUFFER_DIR": "state"}},
	}
	// One right of the group or of others is enough to be shared.
	for _, bit := range []os.FileMode{0o040, 0o020, 0o010, 0o004, 0o002, 0o001, 0o070, 0o050, 0o007, 0o077} {
		cases[fmt.Sprintf("mode %#o", 0o700|bit)] = layout{0o700 | bit, []string{"project/"}, nil}
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			core := enroltest.NewCore(t)
			base := t.TempDir()
			dir := stateLayout(t, base, c.mode, c.entries...)
			before, err := os.Stat(dir)
			if err != nil {
				t.Fatal(err)
			}
			own := enrolEnv(core, base)
			err = enrolKeepsTheCode(t, core, func(k string) string {
				if p, ok := c.env[k]; ok {
					return filepath.Join(base, p)
				}
				return own(k)
			})
			for _, want := range []string{dir, "MEISCOPE_STATE_DIR", "chmod 700"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not say %q", err, want)
				}
			}
			if i := strings.IndexFunc(err.Error(), func(r rune) bool { return !unicode.IsPrint(r) }); i >= 0 {
				t.Errorf("error %q holds a character that is not printable, at %d", err, i)
			}
			if slices.Contains(c.entries, hostile) && !strings.Contains(err.Error(), strconv.Quote(hostile)) {
				t.Errorf("error %q does not name the entry %q", err, hostile)
			}
			after, err := os.Stat(dir)
			if err != nil {
				t.Fatal(err)
			}
			if after.Mode() != before.Mode() || after.Mode()&(os.ModePerm|os.ModeSticky|os.ModeSetgid) != c.mode {
				t.Errorf("mode %v, was %v", after.Mode(), before.Mode())
			}
			if ents, err := os.ReadDir(dir); err != nil || len(ents) != len(c.entries) {
				t.Errorf("the directory now holds %v (%v)", ents, err)
			}
		})
	}
}

// TestEnrolLooksAtEveryEntryOfTheStateDirectory: one foreign entry among
// many of the collector's own is found wherever the file system lists it. The
// order differs between file systems (by hash, by age, newest first), so the
// test reads it and picks a name that is neither the first nor the last (Sentinel C44-E2).
func TestEnrolLooksAtEveryEntryOfTheStateDirectory(t *testing.T) {
	core := enroltest.NewCore(t)
	base := t.TempDir()
	dir, foreign := "", ""
	for i := 0; foreign == ""; i++ {
		if i == 200 {
			t.Fatal("no name that is listed between two others")
		}
		// Made between the others, for a file system that lists by age.
		name := fmt.Sprintf("other-%d", i)
		dir = stateLayout(t, base, 0o755, "ca.pem", "scope-keys.json", "identity.json", "ct-state.json", "scope-versions.json",
			name+"/", "buffer.log", "acked.json", "held.log", "held-acked.json", "lost+found/", ".ca.pem.A", ".enrol-check-A")
		d, err := os.Open(filepath.Clean(dir))
		if err != nil {
			t.Fatal(err)
		}
		names, err := d.Readdirnames(-1)
		if err := errors.Join(err, d.Close()); err != nil {
			t.Fatal(err)
		}
		if at := slices.Index(names, name); at > 0 && at < len(names)-1 {
			foreign = name
		} else if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
	}
	err := enrolKeepsTheCode(t, core, enrolEnv(core, base))
	if !strings.Contains(err.Error(), strconv.Quote(foreign)) {
		t.Fatalf("error %q does not name %s", err, foreign)
	}
	// Without it the same directory is the collector's own.
	if err := os.Remove(filepath.Join(dir, foreign)); err != nil {
		t.Fatal(err)
	}
	if _, errOut, err := runEnrol(t, enrolEnv(core, base), "", "--token", "mse1_handover_check"); err != nil {
		t.Fatalf("control, without the foreign entry: %v (%s)", err, errOut)
	}
}

// TestEnrolAcceptsEveryStateDirectoryLayout: what a state directory may look
// like before enrolment in each supported install is never taken for a
// shared directory, and nothing in it is lost.
func TestEnrolAcceptsEveryStateDirectoryLayout(t *testing.T) {
	const dirMode, image, volume = 0o700, 0o755, 0o775 | os.ModeSetgid
	for name, c := range map[string]struct {
		mode    os.FileMode
		entries []string
		env     map[string]string // setting -> entry of the state directory
		link    bool
	}{
		"systemd, started before enrolment":            {mode: dirMode, link: true},
		"systemd, enrolled again, a buffer kept there": {mode: dirMode, link: true, entries: []string{"ct-state.json", "scope-versions.json", "my-buffer/"}},
		"owner-only, any content":                      {mode: dirMode, entries: []string{"notes.txt"}},
		"container image directory or new volume":      {mode: image},
		"new file system":                              {mode: image, entries: []string{"lost+found/"}},
		"Kubernetes fsGroup volume":                    {mode: volume, entries: []string{"lost+found/"}},
		"volume whose mode was reset, enrolled again":  {mode: volume, entries: []string{"ct-state.json", "scope-versions.json", ".ct-state.json-123"}},
		"identity moved away in part":                  {mode: image, entries: []string{"ca.pem", "identity.json", "scope-keys.json", ".identity.pem.ABC"}},
		"probe left by a killed enrol":                 {mode: image, entries: []string{".enrol-check-ABC", "..enrol-check-ABC.DEF"}},
		"buffer in the directory itself":               {mode: image, entries: []string{"buffer.log", "acked.json", ".acked.json-1", "held.log", "held-acked.json", ".held-acked.json-1"}},
		"files named by settings": {
			mode: image, entries: []string{"buf/", "cursors.json", "ct.json", "versions.json", "c.age", "age.txt", "spool/", "scope.json"},
			env: map[string]string{
				"MEISCOPE_BUFFER_DIR": "buf", "MEISCOPE_ADAPTER_STATE_FILE": "cursors.json", "MEISCOPE_CT_STATE_FILE": "ct.json",
				envScopeState: "versions.json", envCredentialFile: "c.age", envCredentialKey: "age.txt", "MEISCOPE_RECEIVER_DIR": "spool/push", envScopeFile: "scope.json",
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			core := enroltest.NewCore(t)
			base := t.TempDir()
			dir := stateLayout(t, base, c.mode, c.entries...)
			if c.link { // state -> private/state
				if err := errors.Join(os.Mkdir(filepath.Join(base, "private"), 0o700), os.Rename(dir, filepath.Join(base, "private", "state")),
					os.Symlink("private/state", dir)); err != nil {
					t.Fatal(err)
				}
			}
			own := enrolEnv(core, base)
			_, errOut, err := runEnrol(t, func(k string) string {
				if e, ok := c.env[k]; ok {
					return filepath.Join(dir, e)
				}
				return own(k)
			}, "", "--token", "mse1_layout")
			if err != nil {
				t.Fatalf("enrol: %v (%s)", err, errOut)
			}
			if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o700 {
				t.Errorf("state directory %v (%v), want 0700", st.Mode(), err)
			}
			for _, e := range c.entries {
				if _, err := os.Stat(filepath.Join(dir, e)); err != nil {
					t.Errorf("%s is gone: %v", e, err)
				}
			}
		})
	}
	t.Run("the token and the CA bundle are in it", func(t *testing.T) {
		core := enroltest.NewCore(t)
		base := t.TempDir()
		dir := stateLayout(t, base, image, "code")
		if err := os.WriteFile(filepath.Join(dir, "code"), []byte("mse1_layout_file"), 0o600); err != nil {
			t.Fatal(err)
		}
		own := enrolEnv(core, base)
		if err := os.Rename(own(envCABundle), filepath.Join(dir, "core-ca.pem")); err != nil {
			t.Fatal(err)
		}
		_, errOut, err := runEnrol(t, own, "", "--token-file", filepath.Join(dir, "code"), "--ca-bundle", filepath.Join(dir, "core-ca.pem"))
		if err != nil {
			t.Fatalf("enrol: %v (%s)", err, errOut)
		}
	})
}

// TestEnrolKeepsTheCodeWhenADirectoryIsInTheWay: as root or not, enrol does
// not ask the core when one of the identity's names is a directory, and it
// leaves the mode of the state directory as it was (Sentinel C44-E5).
func TestEnrolKeepsTheCodeWhenADirectoryIsInTheWay(t *testing.T) {
	core := enroltest.NewCore(t)
	base := t.TempDir()
	dir := stateLayout(t, base, 0o755, "ca.pem/", "buffer.log")
	_ = enrolKeepsTheCode(t, core, enrolEnv(core, base))
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o755 {
		t.Fatalf("the state directory now has mode %v (%v), want 0755", st.Mode().Perm(), err)
	}
}

// TestEnrolHoldsTheLockOfTheIdentityWhileTheCodeIsSpent: from the last check
// of the state directory until the identity is written nobody else gets the
// lock, so no other writer and no clean-up can make the code be spent for
// nothing. Afterwards the lock is free again.
func TestEnrolHoldsTheLockOfTheIdentityWhileTheCodeIsSpent(t *testing.T) {
	core := enroltest.NewCore(t)
	base := t.TempDir()
	getenv := enrolEnv(core, base)
	take := func() error {
		d, err := statedir.Open(getenv(envStateDir))
		if err != nil {
			return err
		}
		defer func() { _ = d.Close() }()
		l, err := d.Lock(context.Background(), identity.LockFile, statedir.Exclusive, 0)
		if err != nil {
			return err
		}
		return l.Unlock()
	}
	var asked atomic.Int32
	core.OnRequest = func(path string) {
		if path != enrol.EnrolPath {
			return
		}
		asked.Add(1)
		if err := take(); !errors.Is(err, statedir.ErrLocked) {
			t.Errorf("while the core is asked the lock is free: %v", err)
		}
	}
	if _, errOut, err := runEnrol(t, getenv, "", "--token", "mse1_lock_check"); err != nil {
		t.Fatalf("%v (%s)", err, errOut)
	}
	if asked.Load() != 1 {
		t.Errorf("the core was asked %d times", asked.Load())
	}
	if err := take(); err != nil {
		t.Errorf("after enrol: %v", err)
	}
}

// TestEnrolWithoutTheLockKeepsTheCode: when the lock of the identity files
// cannot be taken, the core is not asked, and the same code works once it
// can.
func TestEnrolWithoutTheLockKeepsTheCode(t *testing.T) {
	core := enroltest.NewCore(t)
	base := t.TempDir()
	getenv := enrolEnv(core, base)
	inTheWay := filepath.Join(getenv(envStateDir), identity.LockFile)
	if err := os.MkdirAll(inTheWay, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := enrolKeepsTheCode(t, core, getenv); !strings.Contains(err.Error(), identity.LockFile) {
		t.Errorf("%v", err)
	}
	if err := os.Remove(inTheWay); err != nil {
		t.Fatal(err)
	}
	if _, errOut, err := runEnrol(t, getenv, "", "--token", "mse1_handover_check"); err != nil {
		t.Fatalf("the same code afterwards: %v (%s)", err, errOut)
	}
}
