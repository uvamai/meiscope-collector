package winsec

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// These tests are about directories that change while they are open. They first
// do by hand, without this package, what the package has to withstand.

func openShared(path string, access, share uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(p, access, share, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
}

func reparse(path string, code uint32, b []byte) error {
	h, err := openShared(path, windows.FILE_WRITE_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var n uint32
	return windows.DeviceIoControl(h, code, &b[0], uint32(len(b)), nil, 0, &n, nil) //nolint:gosec // short
}

// mount turns the empty directory at into a junction to the directory to. The
// directory stays the same object.
func mount(at, to string) error {
	name, text := utf16.Encode([]rune(`\??\`+to)), utf16.Encode([]rune(to))
	n, m := uint16(2*len(name)), uint16(2*len(text)) //nolint:gosec // paths of the test
	b := binary.LittleEndian.AppendUint32(nil, windows.IO_REPARSE_TAG_MOUNT_POINT)
	for _, v := range []uint16{8 + n + 2 + m + 2, 0, 0, n, n + 2, m} {
		b = binary.LittleEndian.AppendUint16(b, v)
	}
	for _, v := range append(append(append(name, 0), text...), 0) {
		b = binary.LittleEndian.AppendUint16(b, v)
	}
	return reparse(at, windows.FSCTL_SET_REPARSE_POINT, b)
}

func unmount(at string) error {
	return reparse(at, windows.FSCTL_DELETE_REPARSE_POINT, append(binary.LittleEndian.AppendUint32(nil, windows.IO_REPARSE_TAG_MOUNT_POINT), 0, 0, 0, 0))
}

// linkByHandle gives the file from the second name to, with a handle that may
// only read its attributes.
func linkByHandle(from, to string) error {
	const fileLinkInformation = 11
	h, err := openShared(from, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	name := utf16.Encode([]rune(`\??\` + to))
	b := binary.LittleEndian.AppendUint32(make([]byte, 16), uint32(2*len(name))) //nolint:gosec // a path of the test
	for _, v := range name {
		b = binary.LittleEndian.AppendUint16(b, v)
	}
	var done windows.IO_STATUS_BLOCK
	return windows.NtSetInformationFile(h, &done, &b[0], uint32(len(b)), fileLinkInformation) //nolint:gosec // short
}

// openPlain opens or makes a file relative to a directory, without any of the
// checks of this package.
func openPlain(dir windows.Handle, name string, disposition uint32) error {
	n, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: dir, ObjectName: n, Attributes: windows.OBJ_CASE_INSENSITIVE}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var h windows.Handle
	var done windows.IO_STATUS_BLOCK
	if err := windows.NtCreateFile(&h, windows.FILE_GENERIC_READ|windows.FILE_GENERIC_WRITE, &oa, &done, nil, windows.FILE_ATTRIBUTE_NORMAL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, disposition,
		windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT, 0, 0); err != nil {
		return err
	}
	return windows.CloseHandle(h)
}

func exists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Lstat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

// TestAnOpenDirectoryBecomesAJunction: the service may turn its own empty
// directory into a junction while an administrator has it open.
func TestAnOpenDirectoryBecomesAJunction(t *testing.T) {
	dir := base(t)
	name := newName("mounts")
	as(t, sidOf(name))
	state, elsewhere := filepath.Join(dir, "state"), filepath.Join(dir, "elsewhere")
	check(t, MakeDir(state, ServiceWrites))
	check(t, MakeDir(elsewhere, ServiceWrites))
	e := root(t, elsewhere, ServiceWrites)
	f, err := Create(e, "x", ServiceWrites)
	check(t, errors.Join(err, f.Close()))

	d := root(t, state, ServiceWrites)
	h, err := openShared(state, windows.FILE_LIST_DIRECTORY, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE)
	check(t, err)
	defer func() { _ = windows.CloseHandle(h) }()
	if got := asService(t, dir, name, job{service, []attempt{{Do: "mount", Path: state, To: elsewhere}}}); got[0] != "" {
		t.Fatalf("the open directory did not become a junction: %s", got[0])
	}
	t.Cleanup(func() { check(t, unmount(state)) })

	made, opened := openPlain(h, "plain", windows.FILE_CREATE), openPlain(h, "x", windows.FILE_OPEN)
	// The Windows versions known so far refuse this themselves.
	t.Logf("without the package: made %v, opened %v, made elsewhere: %t", made, opened, exists(t, filepath.Join(elsewhere, "plain")))
	if f, err := Create(d, "key", ServiceWrites); err == nil {
		t.Error("Create made a file")
		_ = f.Close()
	} else {
		t.Logf("Create: %v", err)
	}
	if f, err := Open(d, "x", ServiceWrites); err == nil {
		t.Error("Open opened the file elsewhere")
		_ = f.Close()
	} else {
		t.Logf("Open: %v", err)
	}
	if exists(t, filepath.Join(elsewhere, "key")) {
		t.Error("the file was made elsewhere")
	}
}

// whileMounting does something again and again while the directory at becomes a
// junction to the directory to and a directory again.
func whileMounting(t *testing.T, at, to string, do func()) {
	t.Helper()
	ctx, stop := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() {
		for ctx.Err() == nil {
			if mount(at, to) == nil {
				_ = unmount(at)
			}
		}
		_ = unmount(at)
	})
	defer wg.Wait()
	defer stop()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); {
		do()
	}
}

// TestADirectoryAboveBecomesAJunction: everybody may write in the directory
// above, and it is empty.
func TestADirectoryAboveBecomesAJunction(t *testing.T) {
	dir := base(t)
	above, other := filepath.Join(dir, "above"), filepath.Join(dir, "other")
	mkdir(t, above, loose)
	check(t, MakeDir(other, ServiceWrites))
	t.Cleanup(func() { _ = unmount(above) })
	state, wrong := filepath.Join(above, "state"), filepath.Join(other, "state")

	// By hand: open, look, change, and use the path again.
	h, err := openShared(above, windows.FILE_LIST_DIRECTORY, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE)
	check(t, err)
	check(t, mount(above, other))
	check(t, os.Mkdir(state, 0o700))
	if !exists(t, wrong) {
		t.Error("the path did not lead through the junction, so the test shows nothing")
	}
	check(t, errors.Join(os.Remove(state), unmount(above), windows.CloseHandle(h)))

	made, elsewhere := 0, 0
	whileMounting(t, above, other, func() {
		if MakeDir(state, ServiceWrites) == nil {
			made++
		}
		if exists(t, wrong) {
			elsewhere++
			check(t, os.Remove(wrong))
		}
		_ = os.Remove(state)
	})
	if made == 0 || elsewhere != 0 {
		t.Errorf("MakeDir worked %d times and made the directory elsewhere %d times", made, elsewhere)
	}
	if exists(t, state) {
		check(t, os.Remove(state))
	}
	check(t, MakeDir(wrong, ServiceWrites)) // now only the way there is wrong
	opened := 0
	whileMounting(t, above, other, func() {
		if d, err := OpenRoot(state, ServiceWrites); err == nil {
			opened++
			_ = d.Close()
		}
	})
	if opened != 0 {
		t.Errorf("OpenRoot opened the directory elsewhere %d times", opened)
	}
}

// TestADirectoryAboveIsHeldAlone: whoever may list a directory can open it so
// that nobody else can list it.
func TestADirectoryAboveIsHeldAlone(t *testing.T) {
	dir := base(t)
	state := filepath.Join(dir, "state")
	check(t, MakeDir(state, ServiceWrites))
	if got := asService(t, dir, newName("alone"), job{ServiceSID, []attempt{{Do: "hold alone", Path: dir}}}); got[0] != "" {
		t.Errorf("another account cannot do it: %s", got[0])
	}
	h, err := openShared(dir, windows.FILE_LIST_DIRECTORY, 0)
	check(t, err)
	defer func() { _ = windows.CloseHandle(h) }()
	if _, err := os.ReadDir(dir); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		t.Errorf("without the package: %v", err)
	}
	if d, err := OpenRoot(state, ServiceWrites); err != nil {
		t.Errorf("OpenRoot: %v", err)
	} else {
		_ = d.Close()
	}
	if err := MakeDir(filepath.Join(dir, "second"), ServiceWrites); err != nil {
		t.Errorf("MakeDir: %v", err)
	}
}

// TestAFileToReadInAStateDirectory: the administrator's file that the service
// may only read lies in the directory where it may write.
func TestAFileToReadInAStateDirectory(t *testing.T) {
	dir := base(t)
	name := newName("mixed")
	as(t, sidOf(name))
	state, elsewhere := filepath.Join(dir, "state"), filepath.Join(dir, "elsewhere")
	check(t, MakeDir(state, ServiceWrites))
	mkdir(t, elsewhere, loose)
	f, err := Create(root(t, state, ServiceWrites), "setup", ServiceReads)
	check(t, errors.Join(err, f.Close()))
	at, mine := filepath.Join(state, "setup"), filepath.Join(state, "mine")
	attempts := []attempt{
		{Do: "read", Path: at},
		{Do: "write", Path: at, want: "denied"},
		{Do: "remove", Path: at, want: "denied"},
		{Do: "rename", Path: at, To: at + "-new", want: "denied"},
		{Do: "make", Path: mine},
		{Do: "rename", Path: mine, To: at, want: "denied"},
		{Do: "remove", Path: mine},
		{Do: "change rights", Path: at, want: "denied"},
		{Do: "take over", Path: at, want: "denied"},
		{Do: "mount", Path: state, To: elsewhere, want: "not empty"},
	}
	for i, got := range asService(t, dir, name, job{service, attempts}) {
		if a := attempts[i]; a.want == "" && got != "" || !strings.Contains(got, a.want) {
			t.Errorf("%s %s: %q, want %q", a.Do, a.Path, got, a.want)
		}
	}
}

// TestASecondNameForAnAdministratorsFile: the service may see the file and
// not read it.
func TestASecondNameForAnAdministratorsFile(t *testing.T) {
	dir := base(t)
	name := newName("names")
	as(t, sidOf(name))
	state, victim := filepath.Join(dir, "state"), filepath.Join(dir, "victim")
	check(t, MakeDir(state, ServiceWrites))
	file(t, victim, "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)")
	d := root(t, state, ServiceWrites)
	names := []string{"link", "link through a handle"}
	var attempts []attempt
	for _, do := range names {
		attempts = append(attempts, attempt{Do: do, Path: victim, To: filepath.Join(state, do)})
	}
	for _, do := range names {
		attempts = append(attempts, attempt{Do: "remove", Path: filepath.Join(state, do)})
	}
	got := asService(t, dir, name, job{service, attempts})
	for i, do := range names {
		t.Logf("%s: %q, removed again: %q", do, got[i], got[i+2])
		if got[i] != "" {
			continue // it was not made
		}
		if !strings.Contains(got[i+2], "denied") {
			t.Errorf("%s: the second name was removed: %q", do, got[i+2])
		}
		_, err := Open(d, do, ServiceWrites)
		refused(t, do, err, "")
	}
}

// TestADriveWithoutRights: FAT has no owners and no access lists.
func TestADriveWithoutRights(t *testing.T) {
	dir := base(t)
	// Beside dir, which has to be gone at the end: a disk that stays attached
	// cannot be removed.
	disks := dir + "-disk"
	mkdir(t, disks, "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	disk, letter := filepath.Join(disks, "fat.vhd"), ""
	drives, err := windows.GetLogicalDrives()
	check(t, err)
	for i := 25; i > 3 && letter == ""; i-- {
		if drives&(1<<i) == 0 {
			letter = string(rune('A' + i))
		}
	}
	diskpart := func(lines ...string) error {
		script := filepath.Join(dir, "script.txt")
		if err := os.WriteFile(script, []byte(strings.Join(lines, "\r\n")+"\r\n"), 0o600); err != nil {
			return err
		}
		if out, err := exec.CommandContext(context.Background(), "diskpart", "/s", script).CombinedOutput(); err != nil { //nolint:gosec // a path of the test
			return fmt.Errorf("diskpart: %w: %s", err, out)
		}
		return nil
	}
	choose := fmt.Sprintf(`select vdisk file="%s"`, disk)
	t.Cleanup(func() {
		tidy(t.Logf, "remove the disk", time.Second, func() error { return os.RemoveAll(disks) })
	})
	check(t, diskpart(fmt.Sprintf(`create vdisk file="%s" maximum=100 type=fixed`, disk), choose, "attach vdisk", "create partition primary", "format fs=fat32 quick", "assign letter="+letter))
	t.Cleanup(func() {
		tidy(t.Logf, "detach the disk", time.Second, func() error { return diskpart(choose, "detach vdisk") })
	})
	there := letter + `:\there`
	check(t, os.Mkdir(there, 0o700))
	_, err = OpenRoot(there, ServiceWrites)
	refused(t, "OpenRoot", err, "")
	t.Logf("OpenRoot: %v", err)
	d, err := OpenDir(there) // of which nothing is checked
	check(t, err)
	f, err := CreatePrivate(d, "secret")
	refused(t, "CreatePrivate", err, "")
	t.Logf("CreatePrivate: %v, %v", f, err)
	left, err := os.ReadDir(there)
	if err := errors.Join(err, d.Close()); err != nil || len(left) != 0 {
		t.Errorf("CreatePrivate: %v is left, %v", left, err)
	}
	err = MakeDir(letter+`:\made`, ServiceWrites)
	refused(t, "MakeDir", err, "")
	t.Logf("MakeDir: %v", err)
}

// TestTheServiceCannotMoveItsDirectory: nobody has the directory open.
func TestTheServiceCannotMoveItsDirectory(t *testing.T) {
	dir := base(t)
	name := newName("moves")
	as(t, sidOf(name))
	state, open := filepath.Join(dir, "state"), filepath.Join(dir, "open")
	check(t, MakeDir(state, ServiceWrites))
	mkdir(t, open, loose)
	mkdir(t, filepath.Join(dir, "free"), loose)
	got := asService(t, dir, name, job{service, []attempt{
		{Do: "rename", Path: filepath.Join(dir, "free"), To: filepath.Join(open, "free")},
		{Do: "rename", Path: state, To: filepath.Join(open, "state")},
		{Do: "remove", Path: state},
	}})
	if got[0] != "" {
		t.Errorf("a directory with all rights: %s", got[0])
	}
	for _, g := range got[1:] {
		if !strings.Contains(g, "denied") {
			t.Errorf("the state directory: %q", g)
		}
	}
}

// TestAHandleOfAJunction: the directory becomes a junction when the handle for
// opening its files is there already.
func TestAHandleOfAJunction(t *testing.T) {
	dir := base(t)
	state, elsewhere := filepath.Join(dir, "state"), filepath.Join(dir, "elsewhere")
	check(t, MakeDir(state, ServiceWrites))
	check(t, MakeDir(elsewhere, ServiceWrites))
	f, err := Create(root(t, elsewhere, ServiceWrites), "x", ServiceWrites)
	check(t, errors.Join(err, f.Close()))
	d, err := root(t, state, ServiceWrites).Open(".")
	check(t, err)
	defer func() { _ = d.Close() }()
	check(t, mount(state, elsewhere))
	t.Cleanup(func() { check(t, unmount(state)) })
	for name, disposition := range map[string]uint32{"key": windows.FILE_CREATE, "x": windows.FILE_OPEN} {
		f, err := openAt(d, name, windows.FILE_GENERIC_READ, disposition, windows.FILE_NON_DIRECTORY_FILE, nil)
		if err == nil {
			_ = f.Close()
			t.Errorf("%s was opened", name)
		}
		t.Logf("%s: %v", name, err)
	}
	if exists(t, filepath.Join(elsewhere, "key")) {
		t.Error("the file was made elsewhere")
	}
}

// TestErrorsOfOpening: a Windows that does not know the flag against links
// gets one clear text, whatever is opened.
func TestErrorsOfOpening(t *testing.T) {
	for status, want := range map[windows.NTStatus]error{
		windows.STATUS_INVALID_PARAMETER:         errTooOld,
		windows.STATUS_REPARSE_POINT_ENCOUNTERED: ErrPlace,
		windows.STATUS_OBJECT_NAME_NOT_FOUND:     os.ErrNotExist,
		windows.STATUS_OBJECT_NAME_COLLISION:     os.ErrExist,
	} {
		if err := openError("x", status); !errors.Is(err, want) {
			t.Errorf("%v: %v, want %v", status, err, want)
		}
	}
}
