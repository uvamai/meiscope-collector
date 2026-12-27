//go:build !windows

package statedir

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// envCoarse names a directory on a local file system that counts file times
// in whole seconds, such as ext4 with inodes of 128 bytes.
const envCoarse = "TEST_COARSE_DIR"

// besides reads the file x of dir as root for a while, during which its user
// links and removes a file from elsewhere under that name as fast as possible,
// and returns how often root got the content of the other file.
func besides(t *testing.T, dir, elsewhere string, good bool, during time.Duration) int {
	t.Helper()
	at := filepath.Join(dir, "x")
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			_ = os.Link(elsewhere, at)
			_ = os.Remove(at) //nolint:gosec // the test's own file
			if good && i%8 == 0 {
				_ = os.WriteFile(at, []byte("good"), 0o600) //nolint:gosec // the test's own file
				_ = os.Remove(at)                           //nolint:gosec // the test's own file
			}
		}
	}()
	n, all := 0, 0
	for end := time.Now().Add(during); time.Now().Before(end); all++ {
		if b, _, err := ReadFile(at, 100); err == nil && string(b) == "victim" {
			n++
		}
	}
	close(stop)
	<-stopped
	t.Logf("%d of %d reads", n, all)
	return n
}

// TestNamesInTheServiceDirectory and the two tests after it: root never takes
// a file from elsewhere for one of the directory.
func TestNamesInTheServiceDirectory(t *testing.T) {
	_, dir := serviceDir(t)
	elsewhere := filepath.Join(filepath.Dir(dir), "victim")
	must(t, os.WriteFile(elsewhere, []byte("victim"), 0o600))
	if n := besides(t, dir, elsewhere, false, 3*time.Second); n != 0 {
		t.Errorf("read elsewhere %d times", n)
	}
}

func TestNamesInADirectoryOfSeveralUsers(t *testing.T) {
	needsRoot(t)
	for name, uid := range map[string]int{"of root": 0, "of the service": serviceUser} {
		base := t.TempDir()
		dir, elsewhere := filepath.Join(base, "shared"), filepath.Join(base, "victim")
		must(t, os.Mkdir(dir, 0o700), os.Chmod(dir, 0o777), os.Chown(dir, uid, uid)) //nolint:gosec // others can write to it on purpose
		must(t, os.WriteFile(elsewhere, []byte("victim"), 0o600), os.Chown(elsewhere, uid, uid))
		if n := besides(t, dir, elsewhere, true, 3*time.Second); n != 0 {
			t.Errorf("%s: read elsewhere %d times", name, n)
		}
	}
}

// TestReadWhileTheServiceReplaces: a file that its user replaces all the time is
// read, as the old or the new one.
func TestReadWhileTheServiceReplaces(t *testing.T) {
	_, dir := serviceDir(t)
	at, next := filepath.Join(dir, "x"), filepath.Join(dir, "next")
	replace := func() error {
		return errors.Join(os.WriteFile(next, []byte("good"), 0o600), os.Chown(next, serviceUser, serviceGroup), os.Rename(next, at))
	}
	must(t, replace())
	stop, stopped := make(chan struct{}), make(chan error, 1)
	go func() {
		for {
			select {
			case <-stop:
				stopped <- nil
				return
			case <-time.After(time.Millisecond):
				if err := replace(); err != nil {
					stopped <- err
					return
				}
			}
		}
	}()
	all, busy := 0, 0
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); all++ {
		b, _, err := ReadFile(at, 100)
		if errors.Is(err, ErrRefused) { // ten times in a row
			busy++
		} else if err != nil || string(b) != "good" {
			t.Errorf("%q, %v", b, err)
			break
		}
	}
	close(stop)
	must(t, <-stopped)
	if t.Logf("%d reads, %d gave up", all, busy); busy > all/100 {
		t.Error("too many")
	}
}

// TestNoCountOfNames: where the file system never says how many names a file
// has, that is the error, and it comes at once.
func TestNoCountOfNames(t *testing.T) {
	_, dir := serviceDir(t)
	at := filepath.Join(dir, "x")
	must(t, os.WriteFile(at, []byte("good"), 0o600), os.Chown(at, serviceUser, serviceGroup))
	system := nameCount
	t.Cleanup(func() { nameCount = system })
	nameCount = func(fs.FileInfo) uint64 { return 0 }
	start := time.Now()
	if _, _, err := ReadFile(at, 100); !errors.Is(err, errors.ErrUnsupported) || errors.Is(err, ErrRefused) || time.Since(start) > time.Second {
		t.Errorf("%v after %s", err, time.Since(start))
	}
}

//nolint:gosec // whoever runs the test names the directory
func TestNamesWithTimesInSeconds(t *testing.T) {
	needsRoot(t)
	mount := os.Getenv(envCoarse)
	if mount == "" {
		t.Skip(envCoarse + " is not set")
	}
	dir, elsewhere := filepath.Join(mount, "state"), filepath.Join(mount, "victim")
	must(t, os.RemoveAll(dir), os.Mkdir(dir, 0o700), os.Chown(dir, serviceUser, serviceGroup), os.WriteFile(elsewhere, []byte("victim"), 0o600))
	st, err := os.Stat(elsewhere)
	must(t, err)
	if changed(st).Nanosecond() != 0 {
		t.Fatalf("%s counts in smaller steps", mount)
	}
	if n := besides(t, dir, elsewhere, false, 12*time.Second); n != 0 {
		t.Errorf("read elsewhere %d times", n)
	}
	// A file of root that nobody touches is read, after one wait at most.
	at := filepath.Join(dir, "quiet")
	must(t, os.WriteFile(at, []byte("quiet"), 0o600))
	start := time.Now()
	if b, _, err := ReadFile(at, 100); err != nil || string(b) != "quiet" || time.Since(start) > 4*time.Second {
		t.Errorf("%q, %v after %s", b, err, time.Since(start))
	}
}

// TestLinkInAStickyDirectory: a link of root counts as root's own there only
// if it is not a second name of a link elsewhere.
func TestLinkInAStickyDirectory(t *testing.T) {
	needsRoot(t)
	base := t.TempDir()
	at := func(n string) string { return filepath.Join(base, n) }
	must(t, os.Mkdir(at("tmp"), 0o700), os.Chmod(at("tmp"), 0o777|os.ModeSticky), os.Mkdir(at("target"), 0o700), os.Symlink(at("target"), at("link")))
	if err := os.Link(at("link"), at("tmp/second")); err != nil {
		t.Skip("no second names for links here: ", err)
	}
	if st, err := os.Lstat(at("tmp/second")); err != nil || st.Mode()&fs.ModeSymlink == 0 {
		t.Skip("this system links what the link leads to")
	}
	if root, err := OpenRoot(at("tmp/second"), false); err == nil {
		_ = root.Close()
		t.Error("followed")
	} else if !errors.Is(err, ErrRefused) {
		t.Error(err)
	}
}

const envChild = "TEST_LOCK_USER_DIR"

// TestTheServiceTakesLocksOfRoot: root makes each lock first; then a process
// of the service's user takes it.
func TestTheServiceTakesLocksOfRoot(t *testing.T) {
	if dir := os.Getenv(envChild); dir != "" { // the process of that user
		if os.Geteuid() != serviceUser {
			t.Fatalf("uid %d", os.Geteuid())
		}
		d, err := Open(dir)
		must(t, err)
		for _, n := range LockFiles() {
			l, err := d.Lock(context.Background(), n, Exclusive, 0)
			must(t, err, l.Unlock())
		}
		return
	}
	d, dir := serviceDir(t)
	for _, n := range LockFiles() {
		l, err := d.Lock(context.Background(), n, Exclusive, 0)
		must(t, err, l.Unlock())
	}
	// The user has to reach the directory and this program.
	for p := filepath.Dir(dir); p != os.TempDir() && p != "/" && p != "."; p = filepath.Dir(p) {
		must(t, os.Chmod(p, 0o755)) //nolint:gosec // a directory of the test
	}
	bin := filepath.Join(filepath.Dir(dir), "program")
	from, err := os.Open(os.Args[0]) //nolint:gosec // the test binary itself
	must(t, err)
	to, err := os.OpenFile(bin, os.O_CREATE|os.O_WRONLY, 0o755) //nolint:gosec // a program of the test
	must(t, err)
	_, err = io.Copy(to, from)
	must(t, err, to.Close(), from.Close(), os.Chmod(bin, 0o755))                      //nolint:gosec // a program of the test
	cmd := exec.Command(bin, "-test.run=^TestTheServiceTakesLocksOfRoot$", "-test.v") //nolint:gosec // the test binary itself
	cmd.Dir, cmd.Env = dir, []string{envChild + "=" + dir}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: serviceUser, Gid: serviceGroup}}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
}
