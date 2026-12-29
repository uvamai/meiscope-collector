package winsec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Place is an open directory whose rights were checked. What the files in it
// must be like depends on whose directory it is. Files that an administrator
// sets up, called setup below, can never be changed by the service.
type Place struct {
	root *os.Root
	kind kind
	user string
}

// In checks the open directory root.
func In(root *os.Root) (*Place, error) {
	u, err := user()
	if err != nil {
		return nil, err
	}
	d, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }()
	o, err := lookAt(d)
	p := &Place{root: root, user: u}
	if err == nil {
		p.kind, err = o.kindOf(service, u, OwnDirectories)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", root.Name(), err)
	}
	return p, nil
}

// State reports whether it is the directory where the service keeps its state.
func (p *Place) State() bool { return p.kind == stateKind }

func (p *Place) rule(setup bool) Rule {
	if setup || p.kind == setupKind {
		return ServiceReads
	}
	return ServiceWrites
}

// Check refuses the open file f unless it is as a file in this directory must
// be.
func (p *Place) Check(f *os.File, setup bool) error {
	if p.kind != ownKind {
		return Check(f, p.rule(setup))
	}
	o, err := lookAt(f)
	if err == nil {
		err = o.judgeOwn(p.user)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", f.Name(), err)
	}
	return nil
}

// WhoMade says who can have written the file name, which an administrator sets
// up. It does not read the content.
func (p *Place) WhoMade(name string) (Maker, error) {
	f, err := openIn(p.root, name, windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL, windows.FILE_OPEN, nil)
	if errors.Is(err, os.ErrNotExist) {
		return NoFile, nil
	}
	if err != nil {
		return NoFile, err
	}
	defer func() { _ = f.Close() }()
	o, err := lookAt(f)
	if err != nil {
		return NoFile, err
	}
	return o.maker(p.Check(f, true)), nil
}

// Create makes a new file, as the function Create does. In a directory of the
// user it has the rights that the directory hands down.
func (p *Place) Create(name string, setup bool) (*os.File, error) {
	if p.kind != ownKind {
		return Create(p.root, name, p.rule(setup))
	}
	f, err := openIn(p.root, name, windows.FILE_GENERIC_READ|windows.FILE_GENERIC_WRITE|windows.DELETE, windows.FILE_CREATE, nil)
	if err != nil {
		return nil, err
	}
	if err := p.Check(f, setup); err != nil {
		return nil, errors.Join(err, remove(f), f.Close())
	}
	return f, nil
}

// RenameNew gives the file from the name to, if nothing has that name. The
// file never has two names, which everybody who opens it would refuse.
func (p *Place) RenameNew(from, to string) error { return RenameNew(p.root, from, to) }

// RenameNew is Place.RenameNew for a directory of which nothing was checked.
func RenameNew(root *os.Root, from, to string) error {
	full := filepath.Join(root.Name(), to)
	if !PlainName(to) {
		return fmt.Errorf("%s: %w", full, refuse("it is not a plain file name"))
	}
	f, err := openIn(root, from, windows.DELETE, windows.FILE_OPEN, nil)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	name, err := windows.UTF16FromString(to)
	if err != nil {
		return err
	}
	// As FILE_RENAME_INFORMATION; replace stays 0.
	var info struct {
		replace uint32
		dir     windows.Handle
		size    uint32
		name    [windows.MAX_PATH]uint16
	}
	if len(name) > len(info.name) {
		return &os.LinkError{Op: "rename", Old: from, New: full, Err: windows.ERROR_FILENAME_EXCED_RANGE}
	}
	info.size = uint32(2 * (copy(info.name[:], name) - 1)) //nolint:gosec // at most MAX_PATH
	err = control(d, func(dir windows.Handle) error {
		info.dir = dir
		return control(f, func(h windows.Handle) error {
			var done windows.IO_STATUS_BLOCK
			return windows.NtSetInformationFile(h, &done, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), windows.FileRenameInformation) //nolint:gosec // the call needs the address
		})
	})
	if status := windows.NTStatus(0); errors.As(err, &status) {
		err = status.Errno()
	}
	if err != nil {
		return &os.LinkError{Op: "rename", Old: from, New: full, Err: err}
	}
	return nil
}
