// Package winsec checks and sets owner and rights of the collector's files and
// directories on Windows, on the open file and never on its name.
//
// The rule itself is plain Go and is tested on every system. What reads and
// makes files is built for Windows only.
package winsec

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// ErrRefused is the error for a file or directory that others could read or
// change.
var ErrRefused = errors.New("refused")

// ErrServiceCannotWrite is the error for a file the service needs to write but
// cannot: its own rights are too few, or an entry forbids it something that
// counts for every group it is in. It is not an ErrRefused: the file is safe,
// only the service cannot write it.
var ErrServiceCannotWrite = errors.New("the service cannot write to it")

// ErrPlace is an ErrRefused for a file that is in a place where its rights say
// nothing or that is a link: not on a drive of this machine, for example.
var ErrPlace = fmt.Errorf("%w", ErrRefused)

// Rule says what the collector's service may do with a file or directory.
// SYSTEM and Administrators may do everything, all others nothing.
type Rule int

const (
	// ServiceReads is for what an administrator sets up: the service reads it
	// and can never change it.
	ServiceReads Rule = iota
	// ServiceWrites is for the state of the service: it may own the file and
	// change it, but not its rights.
	ServiceWrites
)

// ServiceSID names the virtual account NT SERVICE\MeiscopeCollector. Windows
// derives it from the name of the service, so it is the same on every machine.
const ServiceSID = "S-1-5-80-1490276463-3235010084-586782751-1278192212-973518635"

const (
	systemSID         = "S-1-5-18"
	administratorsSID = "S-1-5-32-544"
	ownerRightsSID    = "S-1-3-4"   // what an owner may do by being the owner
	personPrefix      = "S-1-5-21-" // people and their groups, in none of which a service is
)

// Access rights as Windows numbers them.
const (
	readControl    = 0x00020000 // read owner and rights
	fullAccess     = 0x001f01ff
	deleteIt       = 0x00010000
	modify         = 0x001301bf // read, write, execute and delete, not the rights
	readExecute    = 0x001200a9
	genericRead    = 0x80000000
	genericWrite   = 0x40000000
	genericExecute = 0x20000000
	readOnly       = readExecute | genericRead | genericExecute
	everything     = 0xffffffff
)

// Kinds and flags of the entries of an access list.
const (
	allowEntry   = 0
	denyEntry    = 1
	inheritToAll = 0x3  // to files and directories
	inheritOnly  = 0x8  // not for the directory itself
	inherited    = 0x10 // comes from the directory above
)

type entry struct {
	kind, flags uint8
	mask        uint32
	sid         string // empty for a kind that is not known here
}

// Maker says who can have written a file that an administrator sets up.
type Maker int

// The makers.
const (
	NoFile        Maker = iota
	Administrator       // and nobody else can change it
	SomebodyElse        // it belongs to somebody else
	Changeable          // it belongs to an administrator, and others can change it
)

// maker judges o, a file in a directory whose files pass the check good.
func (o object) maker(good error) Maker {
	switch {
	case good == nil:
		return Administrator
	case !adminOwns(o.owner):
		return SomebodyElse
	}
	return Changeable
}

// object is what Windows says about an open file or directory.
type object struct {
	disk      bool // a file on a disk, not a pipe or device
	reparse   bool // a link, junction or other redirection
	dir       bool
	links     uint32
	owner     string
	hasList   bool // without a list everybody may do everything
	protected bool // nothing is inherited from above
	list      []entry
}

func refuse(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrRefused}, a...)...)
}

func refusePlace(why string) error { return fmt.Errorf("%w: %s", ErrPlace, why) }

func adminOwns(owner string) bool { return owner == systemSID || owner == administratorsSID }

// judge applies the rule. An entry that is only inherited counts too: it gives
// its rights to every file made in the directory later.
func (o object) judge(r Rule, service string) error {
	serviceMay := uint32(readOnly)
	if r == ServiceWrites {
		serviceMay = modify | genericRead | genericWrite | genericExecute
	}
	return o.only(func(sid string) bool { return r == ServiceWrites && sid == service }, func(sid string) uint32 {
		switch sid {
		case service:
			return serviceMay
		case ownerRightsSID:
			return readControl
		}
		return 0
	})
}

// judgeUser applies the rule for a file of the user who runs a command: SYSTEM,
// Administrators and that user may own it and do everything with it. The
// service may read it, and all others only if othersRead is set.
func (o object) judgeUser(user, service string, othersRead bool) error {
	if o.dir {
		return refuse("it is a directory")
	}
	return o.only(func(sid string) bool { return sid == user }, func(sid string) uint32 {
		switch {
		case sid == user, sid == ownerRightsSID: // every owner that is accepted may do everything
			return everything
		case sid == service, othersRead:
			return readOnly
		}
		return 0
	})
}

// trustedUser is whose files are trusted: those of the user who runs the command,
// but in the installed program only an administrator's. That one also runs as the
// service, which must not trust what it could have written, and what a command
// accepts must be good for the service too.
func trustedUser(user string, own bool) string {
	if own {
		return user
	}
	return administratorsSID
}

// judgeOwn applies the rule for a directory of the user who runs this program,
// and for the files in it: nobody else but SYSTEM and Administrators has any
// right there.
func (o object) judgeOwn(user string) error {
	return o.only(func(sid string) bool { return sid == user }, func(sid string) uint32 {
		if sid == user || sid == ownerRightsSID {
			return everything
		}
		return 0
	})
}

// kind says whose files a directory holds. It is decided once for an open
// directory, and every file in it is judged by it.
type kind int

const (
	setupKind kind = iota // an administrator's, the service only reads
	stateKind             // the state of the service
	ownKind               // of the user who runs this program
)

// kindOf finds the kind of a directory. A directory of the user is not
// accepted for the service itself, which could change the rights there.
func (o object) kindOf(service, user string, own bool) (kind, error) {
	if !o.dir {
		return 0, refuse("it is not a directory")
	}
	if o.judge(ServiceReads, service) == nil {
		return setupKind, nil
	}
	err := o.judge(ServiceWrites, service)
	if err == nil {
		return stateKind, nil
	}
	if !own || user == service {
		return 0, err
	}
	if oerr := o.judgeOwn(user); oerr != nil {
		return 0, fmt.Errorf("as a directory of the service: %w; as one of the user %s: %w", err, user, oerr)
	}
	return ownKind, nil
}

// only refuses an object that is not a plain file or directory on a disk, that
// has another owner than SYSTEM, Administrators or whom mayOwn names, or that
// gives anybody except these two more than may says.
func (o object) only(mayOwn func(sid string) bool, may func(sid string) uint32) error {
	switch {
	case !o.disk:
		return refuse("it is not a file on a disk")
	case o.reparse:
		return refusePlace("it is a link or another redirection (a mounted drive, OneDrive, deduplication)")
	case !o.dir && o.links != 1:
		return refuse("the file has %d names", o.links)
	case !adminOwns(o.owner) && !mayOwn(o.owner):
		return refuse("its owner is %s", o.owner)
	case !o.hasList:
		return refuse("it has no access list")
	}
	for _, e := range o.list {
		if e.kind == denyEntry {
			continue
		}
		if e.kind != allowEntry {
			return refuse("its access list has an entry of the unknown kind %d", e.kind)
		}
		if adminOwns(e.sid) {
			continue
		}
		if m := may(e.sid); m == 0 || e.mask&^m != 0 {
			return refuse("its access list gives %s the rights %#x", e.sid, e.mask)
		}
	}
	return nil
}

// wanted is the access list of what an administrator makes. The service may
// remove and move what is in a directory where it writes, not the directory.
func wanted(r Rule, dir bool, service string) []entry {
	flags, mask := uint8(0), uint32(readExecute)
	if dir {
		flags = inheritToAll
	}
	if r == ServiceWrites {
		mask = modify
	}
	list := []entry{
		{allowEntry, flags, fullAccess, systemSID},
		{allowEntry, flags, fullAccess, administratorsSID},
		{allowEntry, flags, readControl, ownerRightsSID},
	}
	if dir && r == ServiceWrites {
		return append(list, entry{allowEntry, 0, mask &^ deleteIt, service}, entry{allowEntry, flags | inheritOnly, mask, service})
	}
	return append(list, entry{allowEntry, flags, mask, service})
}

// exact reports whether the object has our list, no more and no less, and
// belongs to the system or the administrators.
func (o object) exact(r Rule, service string) error {
	if err := o.judge(r, service); err != nil {
		return err
	}
	if !adminOwns(o.owner) {
		return refuse("its owner is %s", o.owner)
	}
	if !o.protected {
		return refuse("its access list can get more from the directory above")
	}
	return o.has(wanted(r, o.dir, service))
}

// serviceCanWrite reports whether the service can read and write a file that is in a
// directory of its own, whoever made it. An entry that forbids something counts for
// every group: the service is in several of them, and only a person is none.
func (o object) serviceCanWrite(service string) error {
	if err := o.judge(ServiceWrites, service); err != nil {
		return err
	}
	var may uint32
	for _, e := range o.list {
		switch {
		case e.flags&inheritOnly != 0:
		case e.kind == denyEntry && !strings.HasPrefix(e.sid, personPrefix):
			return fmt.Errorf("%w: its access list forbids %s the rights %#x, which can count for the service", ErrServiceCannotWrite, e.sid, e.mask)
		case e.kind == allowEntry && e.sid == service:
			may |= e.mask
		}
	}
	if may&modify != modify {
		return fmt.Errorf("%w: its access list gives the service the rights %#x, and it needs %#x", ErrServiceCannotWrite, may, uint32(modify))
	}
	return nil
}

// ownFile reports whether the object is a file as the service makes it in a
// directory of its own: it belongs to the service and has our list from that
// directory. Without the entry for the owner the service could change it.
func (o object) ownFile(service string) error {
	if err := o.judge(ServiceWrites, service); err != nil {
		return err
	}
	if o.dir || o.owner != service {
		return refuse("it is not a file of the service")
	}
	want := wanted(ServiceWrites, false, service)
	for i := range want {
		want[i].flags = inherited
	}
	return o.has(want)
}

// wantedPrivate is the access list of a file with a secret that a command makes for
// the user who runs it. The service has no part in it.
func wantedPrivate(user string) []entry {
	list := []entry{{allowEntry, 0, fullAccess, systemSID}, {allowEntry, 0, fullAccess, administratorsSID}}
	if adminOwns(user) {
		return list
	}
	return append(list, entry{allowEntry, 0, fullAccess, user})
}

// private reports whether the object is such a file. A file system without rights
// accepts the list and does not keep it.
func (o object) private(user string) error {
	if o.dir {
		return refuse("it is a directory")
	}
	if err := o.judgeOwn(user); err != nil {
		return err
	}
	if !o.protected {
		return refuse("its access list can get more from the directory above")
	}
	return o.has(wantedPrivate(user))
}

// has compares the access list, whatever its order.
func (o object) has(want []entry) error {
	if len(o.list) != len(want) {
		return refuse("its access list has %d entries, not %d", len(o.list), len(want))
	}
	for _, e := range want {
		if !slices.Contains(o.list, e) {
			return refuse("its access list does not give %s the rights %#x", e.sid, e.mask)
		}
	}
	return nil
}

// sddl writes owner and list in the text form of Windows.
func sddl(owner string, list []entry) string {
	s := "O:" + owner + "D:P"
	for _, e := range list {
		flags := ""
		if e.flags&inheritToAll != 0 {
			flags = "OICI"
		}
		if e.flags&inheritOnly != 0 {
			flags += "IO"
		}
		s += fmt.Sprintf("(A;%s;%#x;;;%s)", flags, e.mask, e.sid)
	}
	return s
}
