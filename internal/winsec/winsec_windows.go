package winsec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// service is ServiceSID, except in tests.
var service = ServiceSID

// Check refuses an open file or directory unless the rule holds for it. What is
// read from f afterwards is what was checked, whatever happens to its name.
func Check(f *os.File, r Rule) error {
	o, err := lookAt(f)
	if err == nil {
		err = o.judge(r, service)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", f.Name(), err)
	}
	return nil
}

// control runs do with the handle of f.
func control(f *os.File, do func(h windows.Handle) error) error {
	c, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var derr error
	err = c.Control(func(fd uintptr) { derr = do(windows.Handle(fd)) })
	return errors.Join(err, derr)
}

func lookAt(f *os.File) (o object, err error) {
	err = control(f, func(h windows.Handle) (err error) { o, err = look(h); return err })
	return o, err
}

func look(h windows.Handle) (object, error) {
	var o object
	kind, err := windows.GetFileType(h)
	if err != nil {
		return o, err
	}
	if kind != windows.FILE_TYPE_DISK {
		return o, nil
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return o, err
	}
	o.disk = true
	o.reparse = info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
	o.dir = info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	o.links = info.NumberOfLinks

	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return o, err
	}
	defer runtime.KeepAlive(sd)
	owner, _, err := sd.Owner()
	if err != nil {
		return o, err
	}
	o.owner = owner.String()
	flags, _, err := sd.Control()
	if err != nil {
		return o, err
	}
	o.protected = flags&windows.SE_DACL_PROTECTED != 0
	list, _, err := sd.DACL()
	if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) || err == nil && list == nil {
		return o, nil
	}
	if err != nil {
		return o, err
	}
	o.hasList = true
	for i := range uint32(list.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(list, i, &ace); err != nil {
			return o, err
		}
		e := entry{kind: ace.Header.AceType, flags: ace.Header.AceFlags}
		if e.kind == allowEntry || e.kind == denyEntry { // others are laid out differently
			e.mask = uint32(ace.Mask)
			e.sid = (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String() //nolint:gosec // the entry ends with the SID
		}
		o.list = append(o.list, e)
	}
	return o, nil
}

// asAdmin says whether this process makes files as an administrator, who sets
// owner and rights itself. The service cannot: Windows refuses it a file with
// rights of its own choice where it may not change rights. Nobody else makes
// any.
func asAdmin(r Rule) (bool, error) {
	admins, err := windows.StringToSid(administratorsSID)
	if err != nil {
		return false, err
	}
	if is, err := windows.Token(0).IsMember(admins); err != nil || is {
		return is, err
	}
	u, err := user()
	if err != nil {
		return false, err
	}
	if r == ServiceWrites && u == service {
		return false, nil
	}
	return false, errNeedsAdmin
}

// user is who runs this process.
func user() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

var errNeedsAdmin = errors.New("this needs an administrator")

// descriptor names the owner too: a person can otherwise become the owner of
// what an administrator makes.
func descriptor(r Rule, dir bool) (*windows.SECURITY_DESCRIPTOR, error) {
	return windows.SecurityDescriptorFromString(sddl(administratorsSID, wanted(r, dir, service)))
}

// openDir opens a directory without following a link in its last part. While
// it is open, it cannot be renamed or removed.
func openDir(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// holdAbove opens every directory above path and refuses a link among them.
// The caller releases them when it has opened path.
func holdAbove(path string) (release func(), err error) {
	volume := filepath.VolumeName(path)
	if len(volume) != 2 || !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.Contains(path[2:], ":") {
		return nil, fmt.Errorf("%s: %w", path, refuse("it is not a full path on a drive of this machine"))
	}
	drive, err := windows.UTF16PtrFromString(volume + `\`)
	if err != nil {
		return nil, err
	}
	if windows.GetDriveType(drive) != windows.DRIVE_FIXED {
		return nil, fmt.Errorf("%s: %w", path, refuse("it is not on a fixed drive of this machine"))
	}
	var held []*os.File
	release = func() {
		for _, f := range held {
			_ = f.Close()
		}
	}
	for i := 3; i < len(path); i++ {
		if i > 3 && path[i] != '\\' {
			continue
		}
		f, err := openDir(path[:i])
		if err != nil {
			release()
			return nil, err
		}
		held = append(held, f)
		o, err := lookAt(f)
		if err == nil && (o.reparse || !o.dir) {
			err = refuse("it is a link or not a directory")
		}
		if err != nil {
			release()
			return nil, fmt.Errorf("%s: %w", path[:i], err)
		}
	}
	return release, nil
}

// MakeDir makes the directory path with owner and rights in one step, as an
// administrator. One that exists is accepted only when it is exactly what
// MakeDir would have made; otherwise nothing is changed.
func MakeDir(path string, r Rule) error {
	release, err := holdAbove(path)
	if err != nil {
		return err
	}
	defer release()
	admin, err := asAdmin(r)
	if err == nil && !admin {
		err = errNeedsAdmin
	}
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	sd, err := descriptor(r, true)
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	if err := windows.CreateDirectory(p, &sa); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	f, err := openDir(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	o, err := lookAt(f)
	if err == nil && !o.dir {
		err = refuse("it is not a directory")
	}
	if err == nil {
		err = o.exact(r, service)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// OpenRoot opens the directory path when the rule holds for it and no part of
// the path is a link. The result holds the directory itself: what is opened
// through it is in the directory that was checked, whatever happens to the
// path. Its Name is only text; opening that again would need a new check.
func OpenRoot(path string, r Rule) (*os.Root, error) {
	release, err := holdAbove(path)
	if err != nil {
		return nil, err
	}
	defer release()
	f, err := openDir(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if err := Check(f, r); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	if err := same(f, root); err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return root, nil
}

func same(f *os.File, root *os.Root) error {
	checked, err := f.Stat()
	if err != nil {
		return err
	}
	opened, err := root.Stat(".")
	if err != nil {
		return err
	}
	if !os.SameFile(checked, opened) {
		return refuse("it was changed while it was opened")
	}
	return nil
}

// Create makes a new file in root with owner and rights in one step and opens
// it for reading and writing. It never opens what exists.
//
// What an administrator makes gets our access list. What the service makes
// gets the same one from the directory: Windows lets only somebody who may
// change rights give a new file rights of its own. In both cases the open file is looked
// at before anything is written to it; one that is not right is removed.
func Create(root *os.Root, name string, r Rule) (*os.File, error) {
	full := filepath.Join(root.Name(), name)
	admin, err := asAdmin(r)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", full, err)
	}
	var sd *windows.SECURITY_DESCRIPTOR
	if admin {
		if sd, err = descriptor(r, false); err != nil {
			return nil, err
		}
	}
	f, err := openIn(root, name, windows.FILE_GENERIC_READ|windows.FILE_GENERIC_WRITE|windows.DELETE, windows.FILE_CREATE, sd)
	if err != nil {
		return nil, err
	}
	o, err := lookAt(f)
	switch {
	case err != nil:
	case admin:
		err = o.exact(r, service)
	default:
		err = o.ownFile(service)
	}
	if err != nil {
		return nil, errors.Join(fmt.Errorf("%s: %w", full, err), remove(f), f.Close())
	}
	return f, nil
}

// remove removes the open file itself, whatever its name is now. It is gone
// when the last handle is closed.
func remove(f *os.File) error {
	return control(f, func(h windows.Handle) error {
		yes := byte(1)
		return windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, &yes, 1)
	})
}

// Open opens a file in root for reading when the rule holds for it. A link is
// refused, not followed.
func Open(root *os.Root, name string, r Rule) (*os.File, error) {
	f, err := openIn(root, name, windows.FILE_GENERIC_READ, windows.FILE_OPEN, nil)
	if err != nil {
		return nil, err
	}
	if err := Check(f, r); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// OpenPrivate opens a file that the user who runs this command names, and that
// holds a secret: only SYSTEM, Administrators and that user may change it, and
// nobody else except the service may read it. It can be read and erased through
// the result. No link is followed, in no part of the path.
func OpenPrivate(path string) (*os.File, error) {
	return openOfUser(path, windows.FILE_GENERIC_READ|windows.FILE_WRITE_DATA|windows.DELETE, false)
}

// OpenTrusted opens a file for reading that the user who runs this command
// names, and whose content is trusted: only SYSTEM, Administrators and that user
// may change it. Others may read it. No link is followed, in no part of the path.
func OpenTrusted(path string) (*os.File, error) {
	return openOfUser(path, windows.FILE_GENERIC_READ, true)
}

func openOfUser(path string, access uint32, othersRead bool) (*os.File, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	release, err := holdAbove(path)
	if err != nil {
		return nil, err
	}
	defer release()
	root, err := os.OpenRoot(filepath.Dir(path)) // held, so it is the directory that was looked at
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	f, err := openIn(root, filepath.Base(path), access, windows.FILE_OPEN, nil)
	if err != nil {
		return nil, err
	}
	o, err := lookAt(f)
	who, uerr := user()
	if err = errors.Join(err, uerr); err == nil {
		err = o.judgeUser(who, service, othersRead)
	}
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return f, nil
}

// Erase overwrites a file from OpenPrivate with zeros and removes it. Both
// happen to the open file itself: another file that has its name by now is not
// touched. The file is gone when f is closed.
func Erase(f *os.File) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if _, err := f.WriteAt(make([]byte, st.Size()), 0); err != nil {
		return err
	}
	return errors.Join(f.Sync(), remove(f))
}

func openIn(root *os.Root, name string, access, disposition uint32, sd *windows.SECURITY_DESCRIPTOR) (*os.File, error) {
	full := filepath.Join(root.Name(), name)
	if !filepath.IsLocal(name) || strings.ContainsAny(name, `\/:`) || name == "." {
		return nil, fmt.Errorf("%s: %w", full, refuse("it is not a plain file name"))
	}
	ntName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	var h windows.Handle
	err = control(dir, func(parent windows.Handle) error {
		oa := windows.OBJECT_ATTRIBUTES{
			RootDirectory:      parent,
			ObjectName:         ntName,
			Attributes:         windows.OBJ_CASE_INSENSITIVE,
			SecurityDescriptor: sd,
		}
		oa.Length = uint32(unsafe.Sizeof(oa))
		var done windows.IO_STATUS_BLOCK
		return windows.NtCreateFile(&h, access, &oa, &done, nil, windows.FILE_ATTRIBUTE_NORMAL,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, disposition,
			windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT, 0, 0)
	})
	if status := windows.NTStatus(0); errors.As(err, &status) {
		err = status.Errno()
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: full, Err: err}
	}
	return os.NewFile(uintptr(h), full), nil
}
