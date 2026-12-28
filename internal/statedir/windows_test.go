//go:build windows

package statedir

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/winsec"
	"github.com/uvamai/meiscope-collector/internal/winsec/winsectest"
)

// The state directory of the installed service: an administrator makes it, the
// service writes in it, and nobody else has any right there.

const person = "S-1-5-21-1-2-3-1001"

// stateDir makes a state directory with the real rights. The one above can be
// read by the service only.
func stateDir(t *testing.T) (state, base string) {
	t.Helper()
	base = winsectest.Dir(t)
	outer := filepath.Join(base, "outer")
	state = filepath.Join(outer, "state")
	must(t, winsec.MakeDir(outer, winsec.ServiceReads), winsec.MakeDir(state, winsec.ServiceWrites))
	return state, base
}

func opened(t *testing.T, dir string) *Dir {
	t.Helper()
	d, err := Open(dir)
	must(t, err)
	t.Cleanup(func() { _ = d.Close() })
	return d
}

// checked opens the file name in state as package winsec wants it.
func checked(state, name string, r winsec.Rule) error {
	root, err := winsec.OpenRoot(state, winsec.ServiceWrites)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	f, err := winsec.Open(root, name, r)
	if err != nil {
		return err
	}
	return f.Close()
}

// inDir runs do with the directory that is the first argument.
func inDir(do func(d *Dir, args []string) (string, error)) func([]string) (string, error) {
	return func(args []string) (string, error) {
		d, err := Open(args[0])
		if err != nil {
			return "", err
		}
		defer func() { _ = d.Close() }()
		return do(d, args[1:])
	}
}

var serviceDoes = winsectest.Funcs{
	"replace": inDir(func(d *Dir, a []string) (string, error) { return "", fsutil.Replace(d, a[0], []byte(a[1])) }),
	"create":  inDir(func(d *Dir, a []string) (string, error) { return "", fsutil.CreateNew(d, a[0], []byte(a[1])) }),
	"read": inDir(func(d *Dir, a []string) (string, error) {
		b, _, err := d.Read(a[0], 1<<10)
		return string(b), err
	}),
	"lock": inDir(func(d *Dir, a []string) (string, error) {
		l, err := d.Lock(context.Background(), a[0], Exclusive, time.Second)
		if err != nil {
			return "", err
		}
		return "", l.Unlock()
	}),
	"remove": func(a []string) (string, error) { return "", os.Remove(a[0]) },
	"write":  func(a []string) (string, error) { return "", os.WriteFile(a[0], []byte("changed"), 0o600) },
	"open to everybody": func(a []string) (string, error) {
		sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;WD)")
		if err != nil {
			return "", err
		}
		list, _, err := sd.DACL()
		if err != nil {
			return "", err
		}
		return "", windows.SetNamedSecurityInfo(a[0], windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, list, nil)
	},
	// plant puts one thing after the other in place of a name for a while.
	"plant": func(a []string) (string, error) {
		at, elsewhere, n := a[0], a[1], 0
		for end := time.Now().Add(6 * time.Second); time.Now().Before(end); {
			_ = os.RemoveAll(at)
			for _, put := range []func() error{
				func() error { return os.Mkdir(at, 0o700) },
				func() error { return os.WriteFile(at, []byte("planted"), 0o600) },
				func() error { return os.Link(filepath.Join(elsewhere, "victim"), at) },
			} {
				if put() == nil {
					n++
				}
				_ = os.Remove(at)
			}
		}
		return fmt.Sprint(n), nil
	},
}

func TestMain(m *testing.M) { winsectest.Main(m, serviceDoes) }

// TestFilesInTheStateDirectory: administrator and service each make files,
// both read all of them, and nobody can open them to others.
func TestFilesInTheStateDirectory(t *testing.T) {
	state, base := stateDir(t)
	d := opened(t, state)
	must(t, fsutil.Replace(d, "a", []byte("of the admin")), fsutil.CreateNew(d, "b", []byte("of the admin")))
	l, err := d.Lock(context.Background(), "a.lock", Exclusive, 0)
	must(t, err)
	must(t, l.Unlock())
	if err := d.Mkdir("sub", 0o700); !errors.Is(err, ErrRefused) {
		t.Errorf("a directory: %v", err)
	}
	in := func(name string) string { return filepath.Join(state, name) }
	calls := []winsectest.Call{
		{Do: "read", Args: []string{state, "a"}},
		{Do: "read", Args: []string{state, "b"}},
		{Do: "lock", Args: []string{state, "a.lock"}},
		{Do: "replace", Args: []string{state, "a", "of the service"}},
		{Do: "create", Args: []string{state, "c", "of the service"}},
		{Do: "lock", Args: []string{state, "c.lock"}},
		{Do: "create", Args: []string{state, "b", "again"}},
		{Do: "open to everybody", Args: []string{in("b")}},
		{Do: "open to everybody", Args: []string{in("c")}},
		{Do: "open to everybody", Args: []string{in("a.lock")}},
	}
	want := []winsectest.Result{{Out: "of the admin"}, {Out: "of the admin"}, {}, {}, {}, {}, {Err: "exists"}, {Err: "denied"}, {Err: "denied"}, {Err: "denied"}}
	for i, got := range winsectest.AsService(t, base, calls...) {
		if w := want[i]; got.Out != w.Out || w.Err == "" && got.Err != "" || !strings.Contains(got.Err, w.Err) {
			t.Errorf("%v: %+v, want %+v", calls[i], got, w)
		}
	}
	for name, content := range map[string]string{"a": "of the service", "b": "of the admin", "c": "of the service"} {
		if b, _, err := d.Read(name, 1<<10); err != nil || string(b) != content {
			t.Errorf("%s: %q, %v", name, b, err)
		}
	}
	for _, name := range []string{"a", "b", "c", "a.lock", "c.lock"} {
		if err := checked(state, name, winsec.ServiceWrites); err != nil {
			t.Errorf("%s: %v (%s)", name, err, winsectest.Rights(t, in(name)))
		}
	}
	if got := names(t, state); strings.Contains(got, ".a-") || strings.Contains(got, ".b-") || strings.Contains(got, ".c-") {
		t.Errorf("left behind: %s", got)
	}
}

// TestFilesThatAreRefused: none is read, changed in place or taken as a lock,
// and no content is shown. Replacing one never writes into it.
func TestFilesThatAreRefused(t *testing.T) {
	state, base := stateDir(t)
	d := opened(t, state)
	const ours, secret = "(A;;FA;;;SY)(A;;FA;;;BA)", "content of the file"
	victim := filepath.Join(base, "victim")
	winsectest.File(t, victim, winsectest.Admin, secret)
	for name, plant := range map[string]func(at string){
		"everybody": func(at string) { winsectest.File(t, at, winsectest.Loose, secret) },
		"users read": func(at string) {
			winsectest.File(t, at, "O:BAG:SYD:P"+ours+"(A;;FR;;;BU)", secret)
		},
		"no list": func(at string) { winsectest.File(t, at, "O:BAG:SYD:NO_ACCESS_CONTROL", secret) },
		"link":    func(at string) { must(t, os.Symlink(victim, at)) },
		"second name": func(at string) {
			must(t, os.Link(victim, at))
		},
		"directory": func(at string) { must(t, os.Mkdir(at, 0o700)) },
	} {
		at := filepath.Join(state, name)
		plant(at)
		_, _, readErr := d.Read(name, 1<<10)
		f, writeErr := d.OpenFile(name, os.O_RDWR, 0)
		if writeErr == nil {
			_ = f.Close()
		}
		l, lockErr := d.Lock(context.Background(), name, Exclusive, 0)
		if lockErr == nil {
			_ = l.Unlock()
		}
		for what, err := range map[string]error{"read": readErr, "open to write": writeErr, "lock": lockErr} {
			if err == nil || strings.Contains(err.Error(), secret) || name != "directory" && !errors.Is(err, ErrRefused) {
				t.Errorf("%s, %s: %v", name, what, err)
			}
		}
		if name != "directory" {
			must(t, fsutil.Replace(d, name, []byte("new")))
			if b, _, err := d.Read(name, 1<<10); err != nil || string(b) != "new" {
				t.Errorf("%s, replaced: %q, %v", name, b, err)
			}
		}
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != secret { //nolint:gosec // a path of the test
		t.Errorf("the file elsewhere was changed: %q, %v", b, err)
	}
}

// TestDirectoriesThatAreRefused: also one that would be right, when a link
// leads to it.
func TestDirectoriesThatAreRefused(t *testing.T) {
	state, base := stateDir(t)
	const inherit = "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	at := func(name string) string { return filepath.Join(base, name) }
	winsectest.Mkdir(t, at("everybody"), winsectest.Loose)
	winsectest.Mkdir(t, at("users read"), "O:BAG:SYD:P"+inherit+"(A;OICI;FR;;;BU)")
	winsectest.Mkdir(t, at("only later files"), "O:BAG:SYD:P"+inherit+"(A;OICIIO;FR;;;BU)")
	winsectest.Mkdir(t, at("creator"), "O:BAG:SYD:P"+inherit+"(A;OICIIO;FA;;;CO)")
	winsectest.Mkdir(t, at("a person"), "O:BAG:SYD:P"+inherit+"(A;OICI;FA;;;"+person+")")
	winsectest.Junction(t, at("junction"), state)
	winsectest.Junction(t, at("above"), filepath.Dir(state))
	for _, path := range []string{
		at("everybody"), at("users read"), at("only later files"), at("creator"), at("a person"), at("junction"), filepath.Join(at("above"), "state"),
	} {
		for what, open := range map[string]func(string) (*Dir, error){"Open": Open, "Create": Create} {
			d, err := open(path)
			if err == nil {
				_ = d.Close()
			}
			if !errors.Is(err, ErrRefused) {
				t.Errorf("%s %s: %v", what, path, err)
			}
		}
	}
	if _, err := Open(at("missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
}

// TestTheStateDirectoryIsMade: with its rights from the start, and with
// something in it that the service cannot remove.
func TestTheStateDirectoryIsMade(t *testing.T) {
	state, base := stateDir(t)
	must(t, os.Remove(state))
	for range 2 { // the second time it exists
		d, err := Create(state)
		must(t, err)
		must(t, d.Close())
	}
	root, err := winsec.OpenRoot(state, winsec.ServiceWrites)
	must(t, err)
	must(t, root.Close())
	must(t, winsec.MakeDir(state, winsec.ServiceWrites)) // accepts exactly what it makes
	kept := names(t, state)
	if kept == "" || strings.Contains(kept, " ") {
		t.Fatalf("in the new directory: %q, want one file", kept)
	}
	at := filepath.Join(state, kept)
	for _, r := range winsectest.AsService(t, base, winsectest.Call{Do: "remove", Args: []string{at}}, winsectest.Call{Do: "write", Args: []string{at}}) {
		if !strings.Contains(r.Err, "denied") {
			t.Errorf("the service can change %s: %+v", kept, r)
		}
	}
}

// TestNamesOfWindows: a stream, a device, and names that Windows would change.
func TestNamesOfWindows(t *testing.T) {
	d, _ := openTest(t)
	must(t, fsutil.CreateNew(d, "a", nil))
	for _, name := range []string{"a:stream", "NUL", "a.", "a ", `sub\a`, "C:a"} {
		_, _, readErr := d.Read(name, 1)
		_, openErr := d.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		for what, err := range map[string]error{"read": readErr, "make": openErr, "remove": d.Remove(name), "rename": d.Rename("a", name), "link": d.Link("a", name)} {
			if !errors.Is(err, ErrRefused) {
				t.Errorf("%s %q: %v", what, name, err)
			}
		}
	}
}

// TestAFileThatSomebodyHasOpen: another process reads the file, as a virus
// scanner does, and does not let others remove or replace it meanwhile.
func TestAFileThatSomebodyHasOpen(t *testing.T) {
	d, dir := openTest(t)
	must(t, fsutil.Replace(d, "a", []byte("old")), fsutil.Replace(d, "b", []byte("old")))
	for name, do := range map[string]func() error{
		"a": func() error { return fsutil.Replace(d, "a", []byte("new")) },
		"b": func() error { return d.Remove("b") },
	} {
		release, err := winsectest.Hold(filepath.Join(dir, name), windows.FILE_SHARE_READ)
		must(t, err)
		if err := os.Rename(filepath.Join(dir, name), filepath.Join(dir, "x")); err == nil {
			t.Fatal("the file can be moved, so the test shows nothing")
		}
		time.AfterFunc(300*time.Millisecond, release)
		if err := do(); err != nil {
			t.Errorf("%s, open for a moment: %v", name, err)
		}
	}
	if b, _, err := d.Read("a", 9); err != nil || string(b) != "new" {
		t.Errorf("%q, %v", b, err)
	}
	release, err := winsectest.Hold(filepath.Join(dir, "a"), windows.FILE_SHARE_READ)
	must(t, err)
	start := time.Now()
	if err := fsutil.Replace(d, "a", []byte("never")); err == nil {
		t.Error("replaced while it was open")
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("gave up after %s", took)
	}
	release()
	if b, _, err := d.Read("a", 9); err != nil || string(b) != "new" {
		t.Errorf("after giving up: %q, %v", b, err)
	}
	if got := names(t, dir); got != "a" {
		t.Errorf("left behind: %s", got)
	}
}

// TestTheServicePutsThingsInTheWay: while an administrator works in the
// directory, the service puts directories and files in place of one name.
func TestTheServicePutsThingsInTheWay(t *testing.T) {
	state, base := stateDir(t)
	elsewhere := filepath.Join(base, "elsewhere")
	winsectest.Mkdir(t, elsewhere, winsectest.Admin)
	winsectest.File(t, filepath.Join(elsewhere, "victim"), winsectest.Admin, "victim")
	d := opened(t, state)
	at := filepath.Join(state, "a")
	wait := winsectest.Start(t, base, winsectest.Call{Do: "plant", Args: []string{at, elsewhere}})
	worked, failed := 0, 0
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); {
		if fsutil.Replace(d, "a", []byte("ours")) == nil {
			worked++
		} else {
			failed++
		}
		b, _, err := d.Read("a", 1<<10)
		if err == nil && string(b) != "ours" && string(b) != "planted" && len(b) != 0 {
			t.Fatalf("read %q", b)
		}
	}
	got := wait()[0]
	t.Logf("replaced %d times, failed %d times; the service: %+v", worked, failed, got)
	if worked == 0 || got.Out == "0" || got.Err != "" {
		t.Errorf("replaced %d times, the service: %+v", worked, got)
	}
	if b, err := os.ReadFile(filepath.Join(elsewhere, "victim")); err != nil || string(b) != "victim" { //nolint:gosec // a path of the test
		t.Errorf("the file elsewhere: %q, %v", b, err)
	}
}

// TestTheNameIsSynced: as for the real file system in package fsutil, through
// the open directory.
func TestTheNameIsSynced(t *testing.T) {
	state, _ := stateDir(t)
	d := opened(t, state)
	if err := d.SyncName("x"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("no file: %v", err)
	}
	must(t, fsutil.Replace(d, "x", []byte("1")), d.SyncName("x"), d.SyncDir("."))
	release, err := winsectest.Hold(filepath.Join(state, "x"), 0)
	must(t, err)
	defer release()
	if err := d.SyncName("x"); !errors.Is(err, fsutil.ErrNotFlushed) {
		t.Errorf("held by others: %v", err)
	}
	if err := d.SyncName(`..\outer`); !errors.Is(err, ErrRefused) {
		t.Errorf("a path: %v", err)
	}
}
