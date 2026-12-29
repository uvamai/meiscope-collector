package winsec

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"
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

// shape says what is open, without owner and rights.
func shape(h windows.Handle) (object, error) {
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
	return o, nil
}

func look(h windows.Handle) (object, error) {
	o, err := shape(h)
	if err != nil || !o.disk {
		return o, err
	}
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
	return false, ErrNeedsAdmin
}

// user is who runs this process.
func user() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

// ErrNeedsAdmin is returned to somebody else who makes what only an
// administrator may make.
var ErrNeedsAdmin = errors.New("this needs an administrator")

// descriptor names the owner too: a person can otherwise become the owner of
// what an administrator makes.
func descriptor(r Rule, dir bool) (*windows.SECURITY_DESCRIPTOR, error) {
	return windows.SecurityDescriptorFromString(sddl(administratorsSID, wanted(r, dir, service)))
}

// openAbove opens the directory that path is in and returns it with the last
// part of path. After the drive, each directory is opened in the one before it
// and must not be a link, so nothing is looked up by its path a second time.
// The handles are not in the way of others and others cannot block them: they
// may only read attributes.
func openAbove(path string) (dir *os.File, name string, err error) {
	volume := filepath.VolumeName(path)
	if len(volume) != 2 || !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.Contains(path[2:], ":") {
		return nil, "", fmt.Errorf("%s: %w", path, refusePlace("it is not a full path on a drive of this machine"))
	}
	drive := volume + `\`
	p, err := windows.UTF16PtrFromString(drive)
	if err != nil {
		return nil, "", err
	}
	if windows.GetDriveType(p) != windows.DRIVE_FIXED {
		return nil, "", fmt.Errorf("%s: %w", path, refusePlace("it is not on a fixed drive of this machine"))
	}
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, "", &os.PathError{Op: "open", Path: drive, Err: err}
	}
	dir = os.NewFile(uintptr(h), drive)
	parts := strings.Split(path[len(drive):], `\`)
	for _, part := range parts[:len(parts)-1] {
		next, err := openAt(dir, part, windows.FILE_READ_ATTRIBUTES, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, nil)
		_ = dir.Close()
		if err != nil {
			return nil, "", err
		}
		if err := noLink(next); err != nil {
			_ = next.Close()
			return nil, "", err
		}
		dir = next
	}
	return dir, parts[len(parts)-1], nil
}

// noLink refuses the open file f unless it is a directory and no link.
func noLink(f *os.File) error {
	var o object
	err := control(f, func(h windows.Handle) (err error) { o, err = shape(h); return err })
	if err == nil && (o.reparse || !o.dir) {
		err = refusePlace("it is a link or another redirection, or not a directory")
	}
	if err != nil {
		return fmt.Errorf("%s: %w", f.Name(), err)
	}
	return nil
}

// dirAccess is enough to look at a directory.
const dirAccess = windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL

// MakeDir makes the directory path with owner and rights in one step, as an
// administrator. One that exists is accepted only when it is exactly what
// MakeDir would have made; otherwise nothing is changed.
func MakeDir(path string, r Rule) error {
	above, name, err := openAbove(path)
	if err != nil {
		return err
	}
	defer func() { _ = above.Close() }()
	admin, err := asAdmin(r)
	if err == nil && !admin {
		err = ErrNeedsAdmin
	}
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	sd, err := descriptor(r, true)
	if err != nil {
		return err
	}
	f, err := openAt(above, name, dirAccess, windows.FILE_CREATE, windows.FILE_DIRECTORY_FILE, sd)
	if errors.Is(err, os.ErrExist) {
		f, err = openAt(above, name, dirAccess, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, nil)
	}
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
	return openRoot(path, func(f *os.File) error { return Check(f, r) })
}

// OpenDir is OpenRoot without a rule: it only makes sure that no part of the
// path is a link. In says what the directory is.
func OpenDir(path string) (*os.Root, error) { return openRoot(path, noLink) }

func openRoot(path string, check func(*os.File) error) (*os.Root, error) {
	above, name, err := openAbove(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = above.Close() }()
	f, err := openAt(above, name, dirAccess, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if err := check(f); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(path) // by path: a Root cannot be made from f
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

// CreatePrivate makes a new file in root that only SYSTEM, Administrators and the
// user who runs this command can open, whatever the directory hands down. It never
// opens what exists. The open file is looked at before it is returned; one that is
// not right, as in a file system without rights, is removed.
func CreatePrivate(root *os.Root, name string) (*os.File, error) {
	who, err := user()
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl(who, wantedPrivate(who)))
	if err != nil {
		return nil, err
	}
	f, err := openIn(root, name, windows.FILE_GENERIC_READ|windows.FILE_GENERIC_WRITE|windows.DELETE, windows.FILE_CREATE, sd)
	if err != nil {
		return nil, err
	}
	o, err := lookAt(f)
	if err == nil {
		err = o.private(who)
	}
	if err != nil {
		return nil, errors.Join(fmt.Errorf("%s: %w", filepath.Join(root.Name(), name), err), remove(f), f.Close())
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

// ServiceCanWrite says why the service could not write the file name in root, a
// directory of its own, or nil. A file that is not there is one that the service
// makes. Nothing is changed. The file is opened as the service does it, so that a
// program that holds it is found too.
func ServiceCanWrite(root *os.Root, name string) error {
	f, err := openIn(root, name, windows.FILE_GENERIC_READ|windows.FILE_GENERIC_WRITE, windows.FILE_OPEN, nil)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	o, err := lookAt(f)
	if err == nil {
		err = o.serviceCanWrite(service)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", f.Name(), err)
	}
	return nil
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
// may change it, in the installed program not even that user (trustedUser). Others
// may read it. No link is followed, in no part of the path.
func OpenTrusted(path string) (*os.File, error) {
	return openOfUser(path, windows.FILE_GENERIC_READ, true)
}

func openOfUser(path string, access uint32, othersRead bool) (*os.File, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	above, name, err := openAbove(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = above.Close() }()
	f, err := openAt(above, name, access, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE, nil)
	if err != nil {
		return nil, err
	}
	o, err := lookAt(f)
	who, uerr := user()
	if err = errors.Join(err, uerr); err == nil {
		if othersRead {
			who = trustedUser(who, OwnDirectories)
		}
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
// touched. The file is gone when f is closed, also if it could not be
// overwritten.
func Erase(f *os.File) error { return errors.Join(overwrite(f), remove(f)) }

func overwrite(f *os.File) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if _, err := f.WriteAt(make([]byte, st.Size()), 0); err != nil {
		return err
	}
	return f.Sync()
}

// openIn opens or makes a file in root.
func openIn(root *os.Root, name string, access, disposition uint32, sd *windows.SECURITY_DESCRIPTOR) (*os.File, error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	return openAt(dir, name, access, disposition, windows.FILE_NON_DIRECTORY_FILE, sd)
}

// PlainName reports whether name is the name of a file in a directory and
// stays as it is: no path, stream or device, and nothing that Windows changes.
func PlainName(name string) bool {
	return filepath.IsLocal(name) && !strings.ContainsAny(name, `\/:`) && strings.TrimRight(name, ". ") == name && !strings.ContainsFunc(name, unicode.IsControl)
}

// errTooOld is for a Windows that does not know OBJ_DONT_REPARSE.
var errTooOld = errors.New("this version of Windows cannot open files without following links, so the collector does not run on it")

// openError gives the error of NtCreateFile for full its place among the
// errors of package os.
func openError(full string, err error) error {
	switch status := windows.NTStatus(0); {
	case errors.Is(err, windows.STATUS_REPARSE_POINT_ENCOUNTERED):
		return fmt.Errorf("%s: %w", full, refusePlace("there is a link in the way"))
	case errors.Is(err, windows.STATUS_INVALID_PARAMETER):
		return fmt.Errorf("%s: %w", full, errTooOld)
	case errors.As(err, &status):
		err = status.Errno()
	}
	return &os.PathError{Op: "open", Path: full, Err: err}
}

// openAt opens or makes name in the open directory dir. A link of that name is
// opened itself, not followed, and the caller refuses it.
//
// A directory that is open can still become a junction while it is empty.
// Windows does not open anything relative to such a directory; with
// OBJ_DONT_REPARSE that does not depend on its version.
func openAt(dir *os.File, name string, access, disposition, kind uint32, sd *windows.SECURITY_DESCRIPTOR) (*os.File, error) {
	full := filepath.Join(dir.Name(), name)
	if !PlainName(name) {
		return nil, fmt.Errorf("%s: %w", full, refuse("it is not a plain file name"))
	}
	ntName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	var h windows.Handle
	err = control(dir, func(parent windows.Handle) error {
		oa := windows.OBJECT_ATTRIBUTES{
			RootDirectory:      parent,
			ObjectName:         ntName,
			Attributes:         windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
			SecurityDescriptor: sd,
		}
		oa.Length = uint32(unsafe.Sizeof(oa))
		var done windows.IO_STATUS_BLOCK
		return windows.NtCreateFile(&h, access|windows.SYNCHRONIZE, &oa, &done, nil, windows.FILE_ATTRIBUTE_NORMAL,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, disposition,
			windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_REPARSE_POINT|kind, 0, 0)
	})
	if err != nil {
		return nil, openError(full, err)
	}
	return os.NewFile(uintptr(h), full), nil
}

// shapeOf reads what f is open on: whether it is a disk file, a link and a
// directory, without owner and rights.
func shapeOf(f *os.File) (object, error) {
	var o object
	err := control(f, func(h windows.Handle) error {
		var err error
		o, err = shape(h)
		return err
	})
	return o, err
}

// RemoveRoot removes name in root and everything it holds, by handle and never
// by path. A link of any kind is removed as a link and never entered; a
// directory is emptied through its own handle. What cannot be removed is given
// to report, and the removal goes on.
func RemoveRoot(root *os.Root, name string, report func(error)) {
	dir, err := root.Open(".")
	if err != nil {
		report(fmt.Errorf("%s: %w", filepath.Join(root.Name(), name), err))
		return
	}
	defer func() { _ = dir.Close() }()
	RemoveTree(treeRemover{dir: dir}, name, report)
}

// treeRemover is a Remover over one open directory handle.
type treeRemover struct{ dir *os.File }

func (t treeRemover) Entries() ([]string, error) {
	entries, err := t.dir.ReadDir(-1)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", t.dir.Name(), err)
	}
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name()
	}
	return names, nil
}

// anyKind opens a file as well as a directory. It is the option of NtCreateFile;
// FILE_FLAG_BACKUP_SEMANTICS is the one of CreateFile, and NtCreateFile refuses it.
const anyKind = windows.FILE_OPEN_FOR_BACKUP_INTENT

func (t treeRemover) Open(name string) (EntryKind, Remover, error) {
	// A file is only looked at: one that may not be read can still be removed.
	f, err := openAt(t.dir, name, windows.FILE_READ_ATTRIBUTES, windows.FILE_OPEN, anyKind, nil)
	if err != nil {
		return 0, nil, err
	}
	o, err := shapeOf(f)
	switch {
	case err != nil:
		_ = f.Close()
		return 0, nil, fmt.Errorf("%s: %w", f.Name(), err)
	case o.reparse:
		_ = f.Close()
		return EntryLink, nil, nil
	case !o.dir:
		_ = f.Close()
		return EntryFile, nil, nil
	}
	_ = f.Close()
	// Again to list it. If it has become something else by now, it is refused.
	dir, err := openAt(t.dir, name, windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, nil)
	if err != nil {
		return 0, nil, err
	}
	if err := noLink(dir); err != nil {
		_ = dir.Close()
		return 0, nil, err
	}
	return EntryDir, treeRemover{dir: dir}, nil
}

func (t treeRemover) Remove(name string) error {
	f, err := openAt(t.dir, name, windows.FILE_READ_ATTRIBUTES|windows.DELETE, windows.FILE_OPEN, anyKind, nil)
	if err != nil {
		return err
	}
	return errors.Join(removeEntry(f), f.Close())
}

func (t treeRemover) Close() error { return t.dir.Close() }

// removeEntry is remove, also for a file that is marked as read-only. The name is
// free at once, even when another program still has the file open, so that the
// directory it was in can go too. The error names the entry.
func removeEntry(f *os.File) error {
	err := control(f, func(h windows.Handle) error {
		how := uint32(windows.FILE_DISPOSITION_DELETE | windows.FILE_DISPOSITION_POSIX_SEMANTICS | windows.FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE)
		return windows.SetFileInformationByHandle(h, windows.FileDispositionInfoEx, (*byte)(unsafe.Pointer(&how)), uint32(unsafe.Sizeof(how))) //nolint:gosec // the call needs the address
	})
	if err != nil {
		return fmt.Errorf("%s: %w", f.Name(), err)
	}
	return nil
}

// RemoveEmptyDir removes the directory path itself, but only when it is empty; one
// that holds something is left as it is, with its contents. No part of the path is
// followed as a link. Nobody may have the directory open: the caller closes its Root
// first. What cannot be removed is given to report.
func RemoveEmptyDir(path string, report func(error)) {
	above, name, err := openAbove(path)
	if err != nil {
		report(err)
		return
	}
	defer func() { _ = above.Close() }()
	f, err := openAt(above, name, windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.DELETE, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, nil)
	if err != nil {
		report(err)
		return
	}
	defer func() { _ = f.Close() }()
	if err := noLink(f); err != nil {
		report(err)
		return
	}
	switch entries, err := f.ReadDir(1); {
	case err != nil && !errors.Is(err, io.EOF): // io.EOF: it is empty
		report(fmt.Errorf("%s: %w", path, err))
	case len(entries) > 0: // it holds something that is not ours
	default:
		if err := removeEntry(f); err != nil {
			report(err)
		}
	}
}
