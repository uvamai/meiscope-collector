//go:build !windows

package statedir

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
)

// strictTest is a directory with the rules root has in one of another user;
// the "other user" is the one who runs the test, so no rights are needed.
func strictTest(t *testing.T) (*Dir, string) {
	t.Helper()
	d, dir := openTest(t)
	d.strict, d.give = true, true
	if d.owner.uid == 0 {
		must(t, os.Chown(dir, serviceUser, serviceGroup))
		d.owner = owner{serviceUser, serviceGroup}
	}
	return d, dir
}

const serviceUser, serviceGroup = 61693, 61694

func TestStrictRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		plant func(d *Dir, dir, at string) error
		lock  bool // refused as a lock too
	}{
		"link in the directory": {func(_ *Dir, _, at string) error { return os.Symlink("good", at) }, true},
		"link to elsewhere":     {func(_ *Dir, _, at string) error { return os.Symlink("/etc/hosts", at) }, true},
		"link to nowhere":       {func(_ *Dir, _, at string) error { return os.Symlink("nothing", at) }, true},
		"pipe":                  {func(_ *Dir, _, at string) error { return syscall.Mkfifo(at, 0o600) }, true},
		"directory":             {func(_ *Dir, _, at string) error { return os.Mkdir(at, 0o700) }, true},
		"second name":           {func(_ *Dir, dir, at string) error { return os.Link(filepath.Join(dir, "good"), at) }, false},
	} {
		t.Run(name, func(t *testing.T) {
			d, dir := strictTest(t)
			at := filepath.Join(dir, "x")
			must(t, fsutil.CreateNew(d, "good", []byte("good")), c.plant(d, dir, at))
			if b, _, err := d.Read("x", 100); err == nil || len(b) != 0 || name == "link in the directory" && !strings.Contains(err.Error(), "it is a link") {
				t.Errorf("read: %q, %v", b, err)
			}
			if f, err := d.OpenFile("x", os.O_RDWR, 0); err == nil {
				t.Errorf("opened for writing: %v", f)
			}
			if _, err := d.Lock(context.Background(), "x", Exclusive, 0); (err != nil) != c.lock || errors.Is(err, ErrLocked) {
				t.Errorf("lock: %v", err)
			}
			if name == "directory" {
				return // no file can take its name
			}
			must(t, fsutil.Replace(d, "x", []byte("new")))
			if b, _, err := d.Read("x", 3); err != nil || string(b) != "new" {
				t.Errorf("after a replacement: %q, %v", b, err)
			}
			if b, _, err := d.Read("good", 4); err != nil || string(b) != "good" {
				t.Errorf("the other file: %q, %v", b, err)
			}
		})
	}
}

// TestCrashInCreateNew: the temporary name is still a second name of the
// file. It is taken away, and only it.
func TestCrashInCreateNew(t *testing.T) {
	d, dir := strictTest(t)
	must(t, fsutil.CreateNew(d, "a", []byte("x")), d.Link("a", ".a-CRASH"), fsutil.CreateNew(d, "b", nil), d.Rename("b", ".a-OTHER"))
	if b, _, err := d.Read("a", 1); err != nil || string(b) != "x" {
		t.Errorf("%q, %v", b, err)
	}
	if got := names(t, dir); got != ".a-OTHER a" {
		t.Errorf("entries: %s", got)
	}
}

// TestALockThatWasRemoved: whoever waited for the removed file must not get a
// lock that nobody else sees.
func TestALockThatWasRemoved(t *testing.T) {
	d, dir := openTest(t)
	f, err := d.openLock("x.lock")
	must(t, err, os.Remove(filepath.Join(dir, "x.lock")))
	defer func() { _ = f.Close() }()
	if again, err := d.check(f, "x.lock", true, true); err != nil || !again {
		t.Errorf("removed: %v, %v", again, err)
	}
	l, err := d.Lock(context.Background(), "x.lock", Exclusive, 0)
	must(t, err)
	defer func() { _ = l.Unlock() }()
	if again, err := d.check(f, "x.lock", true, true); err != nil || !again {
		t.Errorf("made anew: %v, %v", again, err)
	}
}

// TestALockRemovedByItsHolder: one that opened the file before it was removed
// gets the lock on it afterwards, and must not take that for the lock of the
// file that has the name by then.
func TestALockRemovedByItsHolder(t *testing.T) {
	d, dir := openTest(t)
	var holders, both atomic.Int32
	var wg sync.WaitGroup
	end := time.Now().Add(2 * time.Second)
	for range 8 {
		wg.Go(func() {
			for time.Now().Before(end) {
				l, err := d.Lock(context.Background(), "x.lock", Exclusive, 0)
				if err != nil {
					continue // taken, or changing all the time
				}
				if holders.Add(1) > 1 {
					both.Add(1)
				}
				time.Sleep(10 * time.Microsecond)
				holders.Add(-1)
				_ = os.Remove(filepath.Join(dir, "x.lock"))
				_ = l.Unlock()
			}
		})
	}
	wg.Wait()
	if n := both.Load(); n != 0 {
		t.Errorf("two holders at the same time, %d times", n)
	}
}

// TestALockOfAnotherUserSaysWhatToDo: the service cannot open a lock that
// belongs to root.
func TestALockOfAnotherUserSaysWhatToDo(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens everything")
	}
	d, dir := openTest(t)
	must(t, os.WriteFile(filepath.Join(dir, "x.lock"), nil, 0o000))
	if _, err := d.Lock(context.Background(), "x.lock", Exclusive, time.Minute); !errors.Is(err, fs.ErrPermission) || !strings.Contains(err.Error(), "remove the file") {
		t.Errorf("%v", err)
	}
}

func needsRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root: run by the root step of the unit job in .github/workflows/pr.yml")
	}
}

func ids(t *testing.T, path string) string {
	t.Helper()
	st, err := os.Lstat(path)
	must(t, err)
	o := ownerOf(st)
	return fmt.Sprintf("%d:%d %v", o.uid, o.gid, st.Mode())
}

// serviceDir is a directory of the service's user, opened by root.
func serviceDir(t *testing.T) (*Dir, string) {
	t.Helper()
	needsRoot(t)
	dir := filepath.Join(t.TempDir(), "state")
	must(t, os.Mkdir(dir, 0o700), os.Chown(dir, serviceUser, serviceGroup))
	d, err := Open(dir)
	must(t, err)
	t.Cleanup(func() { _ = d.Close() })
	if !d.strict || !d.give {
		t.Fatalf("strict %v, give %v", d.strict, d.give)
	}
	return d, dir
}

// TestRootHandsOverWhatItMakes also looks at the lock at the moment it gets
// its name: the service must never find one it cannot open.
func TestRootHandsOverWhatItMakes(t *testing.T) {
	d, dir := serviceDir(t)
	stop, bad := make(chan struct{}), make(chan string, 1)
	go func() {
		defer close(bad)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if st, err := os.Lstat(filepath.Join(dir, "x.lock")); err == nil && ownerOf(st).uid != serviceUser {
				bad <- "the lock belonged to root for a moment"
				return
			}
		}
	}()
	want := fmt.Sprintf("%d:%d -rw-------", serviceUser, serviceGroup)
	for range 200 {
		must(t, fsutil.CreateNew(d, "a", nil), fsutil.Replace(d, "b", nil))
		l, err := d.Lock(context.Background(), "x.lock", Exclusive, 0)
		must(t, err)
		for _, n := range []string{"a", "b", "x.lock"} {
			if got := ids(t, filepath.Join(dir, n)); got != want {
				t.Fatalf("%s: %s", n, got)
			}
		}
		must(t, l.Unlock(), d.Remove("a"), d.Remove("x.lock"))
	}
	close(stop)
	if s := <-bad; s != "" {
		t.Error(s)
	}
	if err := d.Mkdir("sub", 0o700); !errors.Is(err, ErrRefused) {
		t.Errorf("a directory: %v", err)
	}
}

// TestOwners: root changes a file in place only if it belongs to the owner of
// the directory, and reads its own as well.
func TestOwners(t *testing.T) {
	d, dir := serviceDir(t)
	for uid, want := range map[int][3]bool{serviceUser: {true, true, true}, 0: {true, false, false}, 4711: {false, false, false}} {
		at := filepath.Join(dir, "x")
		must(t, os.WriteFile(at, []byte("x"), 0o600), os.Chown(at, uid, uid))
		_, _, readErr := d.Read("x", 1)
		f, writeErr := d.OpenFile("x", os.O_RDWR, 0)
		if writeErr == nil {
			must(t, f.Close())
		}
		l, lockErr := d.Lock(context.Background(), "x", Exclusive, 0)
		if lockErr == nil {
			must(t, l.Unlock())
		}
		if got := [3]bool{readErr == nil, writeErr == nil, lockErr == nil}; got != want {
			t.Errorf("uid %d: read, write, lock %v, want %v (%v; %v; %v)", uid, got, want, readErr, writeErr, lockErr)
		}
		if lockErr != nil && !strings.Contains(lockErr.Error(), "remove the file") {
			t.Errorf("the message does not say what to do: %v", lockErr)
		}
		if got := ids(t, at); !strings.HasPrefix(got, fmt.Sprintf("%d:%d ", uid, uid)) {
			t.Errorf("given away: %s", got)
		}
		must(t, os.Remove(at))
	}
}

// TestRootInAnOpenDirectoryOfItsOwn: others can add entries in a directory
// such as /tmp.
func TestRootInAnOpenDirectoryOfItsOwn(t *testing.T) {
	needsRoot(t)
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0o1777|os.ModeSticky), os.WriteFile(filepath.Join(dir, "own"), nil, 0o600), os.Symlink("own", filepath.Join(dir, "link")))
	d, err := Open(dir)
	must(t, err)
	defer func() { _ = d.Close() }()
	_, _, ownErr := d.Read("own", 1)
	_, _, linkErr := d.Read("link", 1)
	_, writeErr := d.OpenFile("own", os.O_RDWR, 0)
	if d.give || ownErr != nil || !errors.Is(linkErr, ErrRefused) || !errors.Is(writeErr, ErrRefused) {
		t.Errorf("give %v; own file: %v; link: %v; in place: %v", d.give, ownErr, linkErr, writeErr)
	}
}

// TestOpenRootOnTheWay: links on the way to the directory.
func TestOpenRootOnTheWay(t *testing.T) {
	needsRoot(t)
	base := t.TempDir()
	at := func(p string) string { return filepath.Join(base, p) }
	must(
		t, os.MkdirAll(at("private/state"), 0o700), os.MkdirAll(at("victim/inner"), 0o700), os.Mkdir(at("other"), 0o700),
		os.Symlink("private/state", at("state")), os.Symlink(at("private"), at("abs")), os.Symlink("loop", at("loop")),
		os.Symlink(at("nothing"), at("nowhere")), os.Symlink(at("victim"), at("private/state/link")),
		os.Mkdir(at("private/state/sub"), 0o700), os.Symlink("../../victim", at("private/state/up")),
		os.Chown(at("private/state"), serviceUser, serviceGroup), os.Chown(at("private/state/sub"), serviceUser, serviceGroup),
	)
	for path, want := range map[string]string{
		"state": "private/state", "abs/state": "private/state", "state/sub": "private/state/sub", "victim/../state": "private/state",
		"made/twice": "made/twice", "state/sub/new": "private/state/sub/new",
		"state/link": "", "state/link/inner": "", "state/up": "", "state/link/new": "",
		"loop": "", "nowhere": "", "nowhere/new": "",
	} {
		root, err := OpenRoot(at(path), true)
		if want == "" {
			if err == nil {
				t.Errorf("%s was opened", path)
				_ = root.Close()
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		got, gotErr := root.Stat(".")
		st, stErr := os.Stat(at(want))
		must(t, gotErr, stErr, root.Close())
		if !os.SameFile(got, st) {
			t.Errorf("%s led elsewhere", path)
		}
	}
	if got := names(t, at("victim")) + "|" + names(t, at("private/state")) + "|" + names(t, base); got != "inner|link sub up|abs loop made nowhere other private state victim" {
		t.Errorf("made elsewhere: %s", got)
	}
}

// TestOpenRootThroughStickyDirectories: in a directory such as /tmp everybody
// can make links. Root follows its own there and nobody else's, only when the
// directory is root's, and nothing below a directory of another user.
func TestOpenRootThroughStickyDirectories(t *testing.T) {
	needsRoot(t)
	base := t.TempDir()
	at := func(p string) string { return filepath.Join(base, p) }
	must(
		t, os.Mkdir(at("target"), 0o700),
		os.Mkdir(at("tmp"), 0o700), os.Chmod(at("tmp"), 0o777|os.ModeSticky),
		os.Symlink(at("target"), at("tmp/roots")), os.Symlink(at("target"), at("tmp/theirs")),
		os.Lchown(at("tmp/theirs"), serviceUser, serviceGroup),
		os.Mkdir(at("theirtmp"), 0o700), os.Symlink(at("target"), at("theirtmp/roots")),
		os.Chmod(at("theirtmp"), 0o777|os.ModeSticky), os.Chown(at("theirtmp"), serviceUser, serviceGroup),
		os.MkdirAll(at("their/in"), 0o700), os.Symlink(at("target"), at("their/in/roots")),
		os.Chown(at("their"), serviceUser, serviceGroup),
	)
	for path, follow := range map[string]bool{
		"tmp/roots": true, "tmp/theirs": false, "theirtmp/roots": false, "their/in/roots": false,
	} {
		root, err := OpenRoot(at(path), false)
		if (err == nil) != follow {
			t.Errorf("%s: followed %v, want %v (%v)", path, err == nil, follow, err)
		}
		if err == nil {
			_ = root.Close()
		}
	}
}

// TestSwapsWhileRootWorks: the service's user exchanges the names for links
// as fast as it can, while root reads, writes and locks.
func TestSwapsWhileRootWorks(t *testing.T) {
	d, dir := serviceDir(t)
	victim := filepath.Join(filepath.Dir(dir), "victim")
	must(t, os.WriteFile(victim, []byte("victim"), 0o600))
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		plant := filepath.Join(dir, "plant")
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if i%2 == 0 {
				_ = os.Symlink(victim, plant)
			} else {
				_ = os.Link(victim, plant)
			}
			_ = os.Rename(plant, filepath.Join(dir, []string{"a", "x.lock"}[i/2%2]))
		}
	}()
	end := time.Now().Add(3 * time.Second)
	for n := 0; time.Now().Before(end); n++ {
		_ = fsutil.Replace(d, "a", []byte("new"))
		if b, _, err := d.Read("a", 100); err == nil && string(b) != "new" {
			t.Errorf("read %q", b)
			break
		}
		if f, err := d.OpenFile("a", os.O_RDWR, 0); err == nil {
			_, werr := f.WriteAt([]byte("new"), 0)
			must(t, werr, f.Close())
		}
		if l, err := d.Lock(context.Background(), "x.lock", Exclusive, 0); err == nil {
			must(t, l.Unlock())
		}
	}
	close(stop)
	<-stopped
	b, err := os.ReadFile(victim) //nolint:gosec // the test's own file
	if got := ids(t, victim); err != nil || string(b) != "victim" || got != "0:0 -rw-------" {
		t.Errorf("the file elsewhere: %q, %s, %v", b, got, err)
	}
}

// TestASwapWhileRootOpensTheDirectory: the service's user exchanges the
// directory for a link to another one that lies beside it.
func TestASwapWhileRootOpensTheDirectory(t *testing.T) {
	_, dir := serviceDir(t)
	at := func(n string) string { return filepath.Join(dir, n) }
	must(t, os.Mkdir(at("a"), 0o700), os.Mkdir(at("b"), 0o700))
	want, err := os.Stat(at("a"))
	must(t, err)
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = os.Rename(at("a"), at("aside"))
			_ = os.Symlink("b", at("a"))
			_ = os.Remove(at("a"))
			_ = os.Rename(at("aside"), at("a"))
		}
	}()
	opened, elsewhere := 0, 0
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); {
		root, err := OpenRoot(at("a"), false)
		if err != nil {
			continue
		}
		st, err := root.Stat(".")
		must(t, err, root.Close())
		if opened++; !os.SameFile(st, want) {
			elsewhere++
		}
	}
	close(stop)
	<-stopped
	if opened == 0 || elsewhere != 0 {
		t.Errorf("opened %d times, %d of them elsewhere", opened, elsewhere)
	}
}
