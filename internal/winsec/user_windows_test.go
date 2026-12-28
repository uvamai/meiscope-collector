package winsec

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// opener is OpenPrivate or OpenTrusted.
type opener func(path string) (*os.File, error)

func TestFilesOfTheUser(t *testing.T) {
	dir := base(t)
	mayGiveAway(t)
	me, err := user()
	check(t, err)
	const ours = "(A;;FA;;;SY)(A;;FA;;;BA)"
	mine := "O:" + me + "G:SYD:P" + ours + "(A;;FA;;;" + me + ")"
	for name, c := range map[string]struct {
		rights          string
		secret, trusted string // empty: accepted
	}{
		"mine":              {mine, "", ""},
		"of administrators": {"O:BAG:SYD:P" + ours, "", ""},
		"service reads":     {mine + "(A;;FR;;;" + service + ")", "", ""},
		"service writes":    {mine + "(A;;FRFW;;;" + service + ")", service, service},
		"users read":        {mine + "(A;;FR;;;BU)", usersSID, ""},
		"users write":       {mine + "(A;;FRFW;;;BU)", usersSID, usersSID},
		"everybody":         {loose, everyoneSID, everyoneSID},
		"no list":           {"O:" + me + "G:SYD:NO_ACCESS_CONTROL", "no access list", "no access list"},
		"of another person": {"O:" + personSID + "G:SYD:P" + ours, "owner is " + personSID, "owner is " + personSID},
	} {
		at := filepath.Join(dir, name)
		file(t, at, c.rights)
		for _, o := range []struct {
			what string
			open opener
			want string
		}{{"secret", OpenPrivate, c.secret}, {"trusted", OpenTrusted, c.trusted}} {
			f, err := o.open(at)
			if o.want != "" {
				refused(t, name+", "+o.what, err, o.want)
				continue
			}
			if err != nil {
				t.Errorf("%s, %s: %v", name, o.what, err)
				continue
			}
			if b, err := io.ReadAll(f); err != nil || string(b) != "content" {
				t.Errorf("%s, %s: read %q, %v", name, o.what, b, err)
			}
			check(t, f.Close())
		}
	}
}

func TestPathsOfTheUser(t *testing.T) {
	dir := base(t)
	there := filepath.Join(dir, "there")
	mkdir(t, there, "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	good := filepath.Join(there, "file")
	file(t, good, adminOwned)
	check(t, os.Symlink(good, filepath.Join(dir, "symlink")))
	junction(t, filepath.Join(dir, "junction"), there)
	file(t, filepath.Join(there, "two"), adminOwned)
	check(t, os.Link(filepath.Join(there, "two"), filepath.Join(there, "names")))
	t.Chdir(there)
	for _, open := range []opener{OpenPrivate, OpenTrusted} {
		for _, path := range []string{good, "file", `.\file`, `..\there\file`} {
			f, err := open(path)
			if err != nil {
				t.Errorf("%s: %v", path, err)
				continue
			}
			check(t, f.Close())
		}
		for path, want := range map[string]string{
			filepath.Join(dir, "symlink"):          "a link",
			filepath.Join(dir, "junction", "file"): "a link",
			filepath.Join(there, "two"):            "2 names",
			filepath.Join(there, "names"):          "2 names",
			good + ":stream":                       "not a full path",
			`\\localhost\c$\file`:                  "not a full path",
			`\\.\pipe\file`:                        "not a full path",
			"NUL":                                  "not a full path",
		} {
			_, err := open(path)
			refused(t, path, err, want)
		}
		if _, err := open(filepath.Join(there, "missing")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("missing: %v", err)
		}
		if _, err := open(there); err == nil {
			t.Error("a directory was opened")
		}
	}
}

// TestErase: the open file is overwritten and removed; what has its name by
// then stays.
func TestErase(t *testing.T) {
	for name, replace := range map[string]func(t *testing.T, dir, at string){
		"not replaced": nil,
		"by a file":    func(t *testing.T, _, at string) { t.Helper(); file(t, at, adminOwned) },
		"by a link": func(t *testing.T, dir, at string) {
			t.Helper()
			check(t, os.Symlink(filepath.Join(dir, "victim"), at))
		},
		"by a junction": func(t *testing.T, dir, at string) { t.Helper(); junction(t, at, filepath.Join(dir, "elsewhere")) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := base(t)
			at, moved := filepath.Join(dir, "token"), filepath.Join(dir, "moved")
			file(t, at, "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)")
			file(t, filepath.Join(dir, "victim"), adminOwned)
			mkdir(t, filepath.Join(dir, "elsewhere"), "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
			file(t, filepath.Join(dir, "elsewhere", "kept"), adminOwned)
			f, err := OpenPrivate(at)
			check(t, err)
			// Somebody else who has the file open sees what was written to it.
			p, err := windows.UTF16PtrFromString(at)
			check(t, err)
			h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
				nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
			check(t, err)
			reader := os.NewFile(uintptr(h), at)
			if replace != nil {
				check(t, os.Rename(at, moved))
				replace(t, dir, at)
			}
			if err := Erase(f); err != nil {
				t.Error(err)
			}
			b, err := io.ReadAll(reader)
			if err != nil || !bytes.Equal(b, make([]byte, len("content"))) {
				t.Errorf("after it was overwritten: %q, %v", b, err)
			}
			check(t, errors.Join(f.Close(), reader.Close()))
			gone := at
			if replace != nil {
				gone = moved
				if _, err := os.Lstat(at); err != nil {
					t.Errorf("what has the name now was removed: %v", err)
				}
			}
			if _, err := os.Lstat(gone); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("still there: %v", err)
			}
			kept := []string{filepath.Join(dir, "victim"), filepath.Join(dir, "elsewhere", "kept")}
			if name == "by a file" {
				kept = append(kept, at)
			}
			for _, p := range kept {
				if b, err := os.ReadFile(p); err != nil || string(b) != "content" { //nolint:gosec // a path of the test
					t.Errorf("%s: %q, %v", p, b, err)
				}
			}
		})
	}
}

// TestEraseBelowAJunction: the directory of the file becomes a junction to one
// that has a file of the same name, after the file was opened and while it is.
func TestEraseBelowAJunction(t *testing.T) {
	dir := base(t)
	const ours = "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	above, elsewhere := filepath.Join(dir, "above"), filepath.Join(dir, "elsewhere")
	mkdir(t, above, loose)
	mkdir(t, elsewhere, ours)
	at, same, moved := filepath.Join(above, "token"), filepath.Join(elsewhere, "token"), filepath.Join(dir, "moved")
	file(t, at, "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)")
	file(t, same, adminOwned)
	t.Cleanup(func() { _ = unmount(above) })
	kept := func() {
		t.Helper()
		if b, err := os.ReadFile(same); err != nil || string(b) != "content" { //nolint:gosec // a path of the test
			t.Fatalf("the other file: %q, %v", b, err)
		}
	}

	f, err := OpenPrivate(at)
	check(t, err)
	check(t, os.Rename(at, moved)) // only an empty directory can become a junction
	check(t, mount(above, elsewhere))
	if b, err := os.ReadFile(at); err != nil || string(b) != "content" { //nolint:gosec // as above
		t.Errorf("the path does not lead to the other file, so the test shows nothing: %q, %v", b, err)
	}
	check(t, errors.Join(Erase(f), f.Close()))
	kept()
	if _, err := os.Lstat(moved); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the opened file is still there: %v", err)
	}
	check(t, unmount(above))

	opened := 0
	whileMounting(t, above, elsewhere, func() {
		for _, open := range []opener{OpenPrivate, OpenTrusted} {
			if f, err := open(at); err == nil {
				opened++
				_ = f.Close()
			}
		}
	})
	if opened != 0 {
		t.Errorf("the other file was opened %d times", opened)
	}
	kept()
}

// TestEraseWhatCannotBeOverwritten: somebody has locked a part of the file.
func TestEraseWhatCannotBeOverwritten(t *testing.T) {
	at := filepath.Join(base(t), "token")
	file(t, at, "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)")
	f, err := OpenPrivate(at)
	check(t, err)
	g, err := OpenPrivate(at)
	check(t, err)
	check(t, control(g, func(h windows.Handle) error {
		return windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{})
	}))
	if err := Erase(f); err == nil {
		t.Error("it could be overwritten, so the test shows nothing")
	}
	check(t, errors.Join(f.Close(), g.Close()))
	if _, err := os.Lstat(at); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("still there: %v", err)
	}
}

// TestCreatePrivate: whatever the directory hands down, only the system,
// administrators and the user have rights. The file keeps them with its next name.
func TestCreatePrivate(t *testing.T) {
	dir := filepath.Join(base(t), "open")
	mkdir(t, dir, loose)
	root, err := OpenDir(dir)
	check(t, err)
	defer func() { _ = root.Close() }()
	f, err := CreatePrivate(root, "temporary")
	check(t, err)
	_, err = f.WriteString("content")
	check(t, errors.Join(err, f.Close()))
	if _, err := CreatePrivate(root, "temporary"); !errors.Is(err, os.ErrExist) {
		t.Errorf("a second time: %v", err)
	}
	check(t, RenameNew(root, "temporary", "secret"))
	g, err := OpenPrivate(filepath.Join(dir, "secret"))
	check(t, err)
	defer func() { _ = g.Close() }()
	who, err := user()
	check(t, err)
	o, err := lookAt(g)
	check(t, err)
	check(t, o.private(who))
	file(t, filepath.Join(dir, "other"), loose)
	if err := RenameNew(root, "other", "secret"); !errors.Is(err, os.ErrExist) {
		t.Errorf("over a file: %v", err)
	}
	if b, err := io.ReadAll(g); err != nil || string(b) != "content" {
		t.Errorf("%q, %v", b, err)
	}
	for _, name := range []string{"a:b", `a\b`, "a.", "a "} {
		_, err := CreatePrivate(root, name)
		refused(t, name, err, "not a plain file name")
	}
}
