package winsec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// The tests work in ProgramData, on real files, as an administrator. What
// another account may do is tried by a real service: this test program,
// installed for a moment under a virtual account of its own. Each attempt is
// made on an open file too, where it must succeed; otherwise a refusal would
// say nothing.

// loose gives everybody everything.
const loose = "O:BAG:SYD:P(A;OICI;FA;;;WD)"

// adminOwned sets the owner and leaves the rights to the directory above.
// Without it the person who runs the test can be the owner.
const adminOwned = "O:BAG:SY"

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// base makes a directory in ProgramData that only administrators can change.
func base(t *testing.T) string {
	t.Helper()
	admins, err := windows.StringToSid(administratorsSID)
	check(t, err)
	if is, err := windows.Token(0).IsMember(admins); err != nil || !is {
		t.Skipf("needs an administrator (%v)", err)
	}
	data, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	check(t, err)
	dir := filepath.Join(data, fmt.Sprintf("winsec-test-%d-%d", os.Getpid(), rand.Uint32())) //nolint:gosec // a name
	mkdir(t, dir, "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;WD)")
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	return dir
}

func attributes(t *testing.T, rights string) *windows.SecurityAttributes {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(rights)
	check(t, err)
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	return sa
}

func mkdir(t *testing.T, path, rights string) {
	t.Helper()
	p, err := windows.UTF16PtrFromString(path)
	check(t, err)
	check(t, windows.CreateDirectory(p, attributes(t, rights)))
}

// file makes a file with the given rights; without rights it inherits them.
func file(t *testing.T, path, rights string) {
	t.Helper()
	p, err := windows.UTF16PtrFromString(path)
	check(t, err)
	var sa *windows.SecurityAttributes
	if rights != "" {
		sa = attributes(t, rights)
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	f := os.NewFile(uintptr(h), path)
	_, err = f.WriteString("content")
	check(t, errors.Join(err, f.Close()))
}

// mayGiveAway lets this process make files that belong to somebody else.
func mayGiveAway(t *testing.T) {
	t.Helper()
	var token windows.Token
	check(t, windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token))
	defer func() { _ = token.Close() }()
	name, err := windows.UTF16PtrFromString("SeRestorePrivilege")
	check(t, err)
	p := windows.Tokenprivileges{PrivilegeCount: 1}
	p.Privileges[0].Attributes = windows.SE_PRIVILEGE_ENABLED
	check(t, windows.LookupPrivilegeValue(nil, name, &p.Privileges[0].Luid))
	check(t, windows.AdjustTokenPrivileges(token, false, &p, 0, nil, nil))
}

func rightsOf(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	check(t, err)
	return sd.String()
}

func junction(t *testing.T, at, to string) {
	t.Helper()
	if out, err := exec.CommandContext(t.Context(), "cmd", "/c", "mklink", "/J", at, to).CombinedOutput(); err != nil { //nolint:gosec // paths of the test
		t.Fatalf("mklink: %v: %s", err, out)
	}
}

func root(t *testing.T, path string, r Rule) *os.Root {
	t.Helper()
	d, err := OpenRoot(path, r)
	check(t, err)
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func refused(t *testing.T, what string, err error, want string) {
	t.Helper()
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: %v, want a refusal with %q", what, err, want)
	}
}

func TestMakeAndReadBack(t *testing.T) {
	dir := base(t)
	for name, r := range map[string]Rule{"reads": ServiceReads, "writes": ServiceWrites} {
		path := filepath.Join(dir, name)
		for range 2 { // the second time it exists
			check(t, MakeDir(path, r))
		}
		d := root(t, path, r)
		f, err := Create(d, "key.pem", r)
		check(t, err)
		_, err = f.WriteString("secret")
		check(t, err)
		o, err := lookAt(f)
		check(t, errors.Join(err, o.exact(r, service), f.Close()))
		if _, err := Create(d, "key.pem", r); !errors.Is(err, os.ErrExist) {
			t.Errorf("%s, made a second time: %v", name, err)
		}
		g, err := Open(d, "key.pem", r)
		check(t, err)
		if b, err := io.ReadAll(g); err != nil || string(b) != "secret" {
			t.Errorf("%s: read %q, %v", name, b, err)
		}
		check(t, g.Close())
		file(t, filepath.Join(path, "inherits"), adminOwned)
		g, err = Open(d, "inherits", r)
		check(t, err) // what is made in our directory in another way is ours too
		check(t, g.Close())
		for _, bad := range []string{"", ".", "..", `a\b`, "a/b", "key.pem:stream", "NUL", `C:\x`, "key.", "key ", "k\x01y"} {
			if f, err := Create(d, bad, r); !errors.Is(err, ErrRefused) {
				t.Errorf("the name %q: %v, %v", bad, f, err)
			}
		}
	}
	if err := MakeDir(filepath.Join(dir, "reads"), ServiceWrites); !errors.Is(err, ErrRefused) {
		t.Errorf("a directory of the other rule: %v", err)
	}
	if _, err := OpenRoot(filepath.Join(dir, "writes"), ServiceReads); !errors.Is(err, ErrRefused) {
		t.Errorf("opened under the other rule: %v", err)
	}
}

func TestRightsThatAreRefused(t *testing.T) {
	dir := base(t)
	mayGiveAway(t)
	const admin, ours = "O:BAG:SYD:P", "(A;;FA;;;SY)(A;;FA;;;BA)"
	svcMay := func(mask string) string { return "(A;;" + mask + ";;;" + service + ")" }
	both := []Rule{ServiceReads, ServiceWrites}
	path := filepath.Join(dir, "d")
	mkdir(t, path, admin+ours)
	for name, c := range map[string]struct {
		rights, want string
		rules        []Rule
	}{
		"users":               {admin + ours + "(A;;FR;;;BU)", usersSID, both},
		"everyone":            {admin + ours + "(A;;FR;;;WD)", everyoneSID, both},
		"signed in":           {admin + ours + "(A;;FR;;;AU)", "S-1-5-11", both},
		"a person":            {admin + ours + "(A;;FR;;;" + personSID + ")", personSID, both},
		"no list":             {"O:BAG:SYD:NO_ACCESS_CONTROL", "no access list", both},
		"conditional entry":   {admin + ours + "(XA;;FR;;;WD;(Member_of {SID(BA)}))", "unknown kind", both},
		"owned by a person":   {"O:" + personSID + "G:SYD:P" + ours, "owner is " + personSID, both},
		"service writes":      {admin + ours + svcMay("0x1301bf"), "rights", both[:1]},
		"service owns":        {"O:" + service + "G:SYD:P" + ours, "owner is " + service, both[:1]},
		"service changes all": {admin + ours + svcMay("FA"), "rights", both},
		"owner changes all":   {admin + ours + "(A;;FA;;;OW)", ownerRightsSID, both},
	} {
		at := filepath.Join(path, name)
		file(t, at, c.rights)
		for _, r := range c.rules {
			f, err := os.Open(at) //nolint:gosec // a path of the test
			check(t, err)
			refused(t, name, Check(f, r), c.want)
			check(t, f.Close())
		}
	}
	// What a loose directory above hands down.
	mkdir(t, filepath.Join(dir, "loose"), loose)
	file(t, filepath.Join(dir, "loose", "f"), adminOwned)
	mkdir(t, filepath.Join(dir, "later"), "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;FR;;;BU)")
	f, err := os.Open(filepath.Join(dir, "loose", "f")) //nolint:gosec // a path of the test
	check(t, err)
	refused(t, "inherited", Check(f, ServiceWrites), everyoneSID)
	check(t, f.Close())
	_, err = OpenRoot(filepath.Join(dir, "later"), ServiceWrites)
	refused(t, "for later files only", err, usersSID)
}

func TestLinksAreRefused(t *testing.T) {
	dir := base(t)
	mayGiveAway(t)
	there, outer := filepath.Join(dir, "there"), filepath.Join(dir, "outer")
	check(t, MakeDir(there, ServiceWrites))
	check(t, MakeDir(filepath.Join(there, "below"), ServiceWrites))
	check(t, MakeDir(outer, ServiceWrites))
	d := root(t, outer, ServiceWrites)
	f, err := Create(d, "target", ServiceWrites)
	check(t, err)
	check(t, f.Close())

	at := filepath.Join(outer, "junction")
	junction(t, at, there)
	if r, err := os.OpenRoot(at); err != nil { // without the check it is followed
		t.Errorf("the junction does not work: %v", err)
	} else {
		_ = r.Close()
	}
	_, err = OpenRoot(at, ServiceWrites)
	refused(t, "junction", err, "a link")
	_, err = OpenRoot(filepath.Join(at, "below"), ServiceWrites)
	refused(t, "junction above", err, "a link")
	refused(t, "make at a junction", MakeDir(at, ServiceWrites), "a link")
	refused(t, "make below a junction", MakeDir(filepath.Join(at, "new"), ServiceWrites), "a link")
	if _, err := os.Lstat(filepath.Join(there, "new")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("something was made behind the junction: %v", err)
	}

	check(t, os.Symlink(filepath.Join(outer, "target"), filepath.Join(outer, "symlink")))
	_, err = Open(d, "symlink", ServiceWrites)
	refused(t, "symbolic link", err, "a link")
	if _, err := Create(d, "symlink", ServiceWrites); !errors.Is(err, os.ErrExist) {
		t.Errorf("made over a symbolic link: %v", err)
	}
	g, err := Open(d, "target", ServiceWrites)
	check(t, err)
	check(t, g.Close())
	check(t, os.Link(filepath.Join(outer, "target"), filepath.Join(outer, "hardlink")))
	for _, name := range []string{"target", "hardlink"} {
		_, err = Open(d, name, ServiceWrites)
		refused(t, name+" with two names", err, "2 names")
	}
	for _, p := range []string{`\\localhost\c$\x`, `\\?\C:\x`, `\\.\C:\x`, `C:x`, `\x`, `x`, `C:\a\..\b`, `C:\a:b`} {
		_, err = OpenRoot(p, ServiceWrites)
		refused(t, p, err, "not a full path")
	}
	drives, err := windows.GetLogicalDrives()
	check(t, err)
	for i := range 26 {
		if drives&(1<<i) == 0 {
			_, err = OpenRoot(string(rune('A'+i))+`:\x`, ServiceWrites)
			refused(t, "a drive that is not there", err, "not on a fixed drive")
			break
		}
	}
	null, err := os.Open("NUL")
	check(t, err)
	refused(t, "a device", Check(null, ServiceWrites), "not a file on a disk")
	check(t, null.Close())
}

// TestTheOpenedDirectoryStays: after OpenRoot has returned, the directory
// cannot be moved away, and what is made through it is in it.
func TestTheOpenedDirectoryStays(t *testing.T) {
	dir := base(t)
	above := filepath.Join(dir, "above")
	mkdir(t, above, loose)
	state := filepath.Join(above, "state")
	check(t, MakeDir(state, ServiceWrites))
	d, err := OpenRoot(state, ServiceWrites)
	check(t, err)
	for _, p := range []string{state, above} {
		if err := os.Rename(p, p+"-moved"); err == nil {
			t.Errorf("%s was moved while it was open", p)
		}
	}
	f, err := Create(d, "key", ServiceWrites)
	check(t, err)
	check(t, errors.Join(f.Close(), d.Close()))
	if _, err := os.Lstat(filepath.Join(state, "key")); err != nil {
		t.Error(err)
	}
	check(t, os.Rename(state, state+"-moved")) // once it is closed, it can be
}

func TestAFolderMadeInAdvanceIsRefused(t *testing.T) {
	dir := base(t)
	mayGiveAway(t)
	exactly := sddl(personSID, wanted(ServiceWrites, true, service))
	for name, rights := range map[string]string{"open": loose, "of a person": exactly} {
		for _, filled := range []bool{false, true} {
			path := filepath.Join(dir, fmt.Sprintf("%s %t", name, filled))
			mkdir(t, path, rights)
			if filled {
				file(t, filepath.Join(path, "identity.pem"), loose)
			}
			before := rightsOf(t, path)
			refused(t, path, MakeDir(path, ServiceWrites), "")
			if after := rightsOf(t, path); after != before {
				t.Errorf("%s was changed: %s, before %s", path, after, before)
			}
		}
	}
	// The right list, but rights from above can be added to it later.
	plain := filepath.Join(dir, "plain")
	mkdir(t, plain, "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)")
	mkdir(t, filepath.Join(plain, "state"), strings.Replace(sddl(administratorsSID, wanted(ServiceWrites, true, service)), "D:P", "D:", 1))
	refused(t, "not protected", MakeDir(filepath.Join(plain, "state"), ServiceWrites), "can get more from the directory above")
	file(t, filepath.Join(dir, "file"), "")
	if err := MakeDir(filepath.Join(dir, "file"), ServiceWrites); err == nil {
		t.Error("a file was taken for a directory")
	}
}

// TestSwapWhileOpening: somebody who can change the directory above puts a
// junction in the place of the directory again and again.
func TestSwapWhileOpening(t *testing.T) {
	dir := base(t)
	above := filepath.Join(dir, "above")
	mkdir(t, above, loose)
	state, aside, other := filepath.Join(above, "state"), filepath.Join(above, "aside"), filepath.Join(dir, "other")
	check(t, MakeDir(state, ServiceWrites))
	check(t, MakeDir(other, ServiceWrites)) // its rights are right: only the way there is wrong
	file(t, filepath.Join(other, "wrong"), "")
	link := filepath.Join(above, "link")
	junction(t, link, other)

	ctx, stop := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() {
		for ctx.Err() == nil {
			if os.Rename(state, aside) != nil {
				continue
			}
			for os.Rename(link, state) != nil { //nolint:revive // until it works
			}
			for os.Rename(state, link) != nil { //nolint:revive // as above
			}
			for os.Rename(aside, state) != nil { //nolint:revive // as above
			}
		}
	})
	defer wg.Wait()
	defer stop()
	try := func(open func() (*os.Root, error)) (right, wrong int) {
		for end := time.Now().Add(3 * time.Second); time.Now().Before(end); {
			d, err := open()
			if err != nil {
				continue
			}
			if _, err := d.Lstat("wrong"); err == nil {
				wrong++
			} else {
				right++
			}
			_ = d.Close()
		}
		return right, wrong
	}
	if _, wrong := try(func() (*os.Root, error) { return os.OpenRoot(state) }); wrong == 0 {
		t.Error("the swap never worked without the check, so the test shows nothing")
	}
	right, wrong := try(func() (*os.Root, error) { return OpenRoot(state, ServiceWrites) })
	if wrong != 0 || right == 0 {
		t.Errorf("opened the right directory %d times and the wrong one %d times", right, wrong)
	}
}

// attempt is something that the other account tries.
type attempt struct {
	Do, Path, To string
	want         string // for the test, not for the service
}

type job struct {
	Service  string // whom the rule takes for the collector's service
	Attempts []attempt
}

type report struct {
	SID     string
	Results []string // empty: it worked
}

func (a attempt) try() error {
	switch a.Do {
	case "read":
		_, err := os.ReadFile(a.Path)
		return err
	case "list":
		_, err := os.ReadDir(a.Path)
		return err
	case "write":
		f, err := os.OpenFile(a.Path, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			return err
		}
		_, err = f.WriteString("+")
		return errors.Join(err, f.Close())
	case "make":
		return os.WriteFile(a.Path, []byte("x"), 0o600)
	case "make a directory":
		return os.Mkdir(a.Path, 0o700)
	case "remove":
		return os.Remove(a.Path)
	case "rename":
		return os.Rename(a.Path, a.To)
	case "change rights":
		sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;WD)")
		if err != nil {
			return err
		}
		list, _, err := sd.DACL()
		if err != nil {
			return err
		}
		return windows.SetNamedSecurityInfo(a.Path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, list, nil)
	case "take over":
		u, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err != nil {
			return err
		}
		return windows.SetNamedSecurityInfo(a.Path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, u.User.Sid, nil, nil, nil)
	case "mount":
		return mount(a.Path, a.To)
	case "link":
		return os.Link(a.Path, a.To)
	case "link through a handle":
		return linkByHandle(a.Path, a.To)
	case "hold alone":
		h, err := openShared(a.Path, windows.FILE_LIST_DIRECTORY, 0)
		if err != nil {
			return err
		}
		return windows.CloseHandle(h)
	case "MakeDir":
		return MakeDir(a.Path, ServiceWrites)
	case "Create", "Create for reading":
		r := ServiceWrites
		if a.Do != "Create" {
			r = ServiceReads
		}
		d, err := OpenRoot(filepath.Dir(a.Path), ServiceWrites)
		if err != nil {
			return err
		}
		defer func() { _ = d.Close() }()
		f, err := Create(d, filepath.Base(a.Path), r)
		if err != nil {
			return err
		}
		return f.Close()
	}
	return errors.New("unknown attempt " + a.Do)
}

const helperArg = "winsec-helper"

type helper struct{ in, out string }

func (h helper) Execute(_ []string, _ <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	s <- svc.Status{State: svc.Running}
	if err := h.run(); err != nil {
		_ = os.WriteFile(h.out+".error", []byte(err.Error()), 0o600)
		return true, 1
	}
	return false, 0
}

func (h helper) run() error {
	b, err := os.ReadFile(h.in)
	if err != nil {
		return err
	}
	var j job
	if err := json.Unmarshal(b, &j); err != nil {
		return err
	}
	service = j.Service
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	r := report{SID: u.User.Sid.String()}
	for _, a := range j.Attempts {
		text := ""
		if err := a.try(); err != nil {
			text = err.Error()
		}
		r.Results = append(r.Results, text)
	}
	if b, err = json.Marshal(r); err != nil {
		return err
	}
	return os.WriteFile(h.out, b, 0o600)
}

func TestMain(m *testing.M) {
	if len(os.Args) == 4 && os.Args[1] == helperArg {
		if err := svc.Run("", helper{os.Args[2], os.Args[3]}); err != nil {
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

// asService lets a new service with the given name make the attempts, under
// its own virtual account.
func asService(t *testing.T, dir, name string, j job) []string {
	t.Helper()
	drop := filepath.Join(dir, "drop-"+name)
	mkdir(t, drop, loose)
	in, out, exe := filepath.Join(drop, "job.json"), filepath.Join(drop, "report.json"), filepath.Join(drop, "helper.exe")
	b, err := json.Marshal(j)
	check(t, err)
	check(t, os.WriteFile(in, b, 0o600))
	self, err := os.Executable()
	check(t, err)
	b, err = os.ReadFile(self) //nolint:gosec // this program
	check(t, err)
	check(t, os.WriteFile(exe, b, 0o600)) //nolint:gosec // as above

	m, err := mgr.Connect()
	check(t, err)
	defer func() { _ = m.Disconnect() }()
	s, err := m.CreateService(name, exe, mgr.Config{ServiceStartName: `NT SERVICE\` + name, StartType: mgr.StartManual}, helperArg, in, out)
	check(t, err)
	defer func() { check(t, errors.Join(s.Delete(), s.Close())) }()
	check(t, s.Start())
	for end := time.Now().Add(time.Minute); ; time.Sleep(50 * time.Millisecond) {
		st, err := s.Query()
		check(t, err)
		if st.State == svc.Stopped {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the service did not end")
		}
	}
	// The service has stopped a moment before its process ends, and until then
	// the program cannot be removed.
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		err := os.Remove(exe) //nolint:gosec // as above
		if err == nil {
			break
		}
		if time.Now().After(end) {
			t.Fatal(err)
		}
	}
	b, err = os.ReadFile(out) //nolint:gosec // a path of the test
	if err != nil {
		why, _ := os.ReadFile(out + ".error") //nolint:gosec // as above
		t.Fatalf("no report: %v: %s", err, why)
	}
	var r report
	check(t, json.Unmarshal(b, &r))
	if r.SID != sidOf(name) || len(r.Results) != len(j.Attempts) {
		t.Fatalf("ran as %s, want %s, with %d results", r.SID, sidOf(name), len(r.Results))
	}
	return r.Results
}

func as(t *testing.T, sid string) {
	t.Helper()
	service = sid
	t.Cleanup(func() { service = ServiceSID })
}

func newName(kind string) string { return fmt.Sprintf("winsec-%s-%d", kind, rand.Uint32()) } //nolint:gosec // a name

// expect makes the attempts on files with our rights and on open ones.
func expect(t *testing.T, name string, r Rule, works map[string]bool) {
	t.Helper()
	dir := base(t)
	closed, open := filepath.Join(dir, "closed"), filepath.Join(dir, "open")
	check(t, MakeDir(closed, r))
	mkdir(t, open, loose)
	d := root(t, closed, r)
	j := job{Service: service}
	type key struct {
		what string
		open bool
	}
	var keys []key
	for _, do := range []string{"read", "list", "write", "make", "remove", "rename", "replace", "change rights", "take over"} {
		for _, in := range []string{closed, open} {
			at := filepath.Join(in, do)
			switch {
			case do == "make":
			case in == open:
				file(t, at, "")
			default:
				f, err := Create(d, do, r)
				check(t, err)
				check(t, f.Close())
			}
			a := attempt{Do: do, Path: at, To: at + "-new"}
			switch do {
			case "list":
				a.Path = in
			case "replace": // a file of its own over ours
				mine := filepath.Join(dir, "drop-"+name, filepath.Base(in))
				j.Attempts = append(j.Attempts, attempt{Do: "make", Path: mine})
				keys = append(keys, key{"prepare", true})
				a = attempt{Do: "rename", Path: mine, To: at}
			}
			j.Attempts = append(j.Attempts, a)
			keys = append(keys, key{do, in == open})
		}
	}
	for i, got := range asService(t, dir, name, j) {
		k := keys[i]
		if want := k.open || works[k.what]; (got == "") != want {
			t.Errorf("%s, open file %t: %q, should work: %t", k.what, k.open, got, want)
		} else if got != "" && !strings.Contains(got, "Access is denied") {
			t.Errorf("%s failed for another reason: %s", k.what, got)
		}
	}
}

func TestAnotherAccountCanDoNothing(t *testing.T) {
	expect(t, newName("other"), ServiceWrites, nil)
}

func TestTheServiceCannotChangeWhatItReads(t *testing.T) {
	name := newName("reads")
	as(t, sidOf(name))
	expect(t, name, ServiceReads, map[string]bool{"read": true, "list": true})
}

func TestTheServiceWritesButKeepsTheRights(t *testing.T) {
	name := newName("writes")
	as(t, sidOf(name))
	expect(t, name, ServiceWrites, map[string]bool{
		"read": true, "list": true, "write": true, "make": true, "remove": true, "rename": true, "replace": true,
	})
}

// TestFilesThatTheServiceMakes: the service owns them, has its rights from the
// directory, and still cannot give others rights on them. Without the entry
// for the owner it could.
func TestFilesThatTheServiceMakes(t *testing.T) {
	dir := base(t)
	mayGiveAway(t)
	name := newName("makes")
	as(t, sidOf(name))
	state := filepath.Join(dir, "state")
	check(t, MakeDir(state, ServiceWrites))
	without := filepath.Join(dir, "without")
	file(t, without, sddl(service, slices.Delete(wanted(ServiceWrites, false, service), 2, 3)))
	key, below := filepath.Join(state, "key"), filepath.Join(state, "below")
	attempts := []attempt{
		{Do: "Create", Path: key},
		{Do: "change rights", Path: key},
		{Do: "change rights", Path: without},
		{Do: "Create for reading", Path: filepath.Join(state, "setup")},
		{Do: "Create", Path: key},
		{Do: "MakeDir", Path: filepath.Join(state, "made")},
		{Do: "make a directory", Path: below},
		{Do: "Create", Path: filepath.Join(below, "key")},
	}
	for i, want := range []string{"", "Access is denied", "", "needs an administrator", "exists", "needs an administrator", "", ""} {
		attempts[i].want = want
	}
	for i, got := range asService(t, dir, name, job{service, attempts}) {
		a := attempts[i]
		if a.want == "" && got != "" || !strings.Contains(got, a.want) {
			t.Errorf("%s %s: %q, want %q", a.Do, a.Path, got, a.want)
		}
	}
	for _, in := range []string{state, below} {
		f, err := Open(root(t, in, ServiceWrites), "key", ServiceWrites)
		check(t, err)
		o, err := lookAt(f)
		check(t, errors.Join(err, o.ownFile(service), f.Close()))
	}
}

// TestNothingOrTooLittleToInherit: the directory passes the rule, but does not
// hand our list down. The service must not get a file there.
func TestNothingOrTooLittleToInherit(t *testing.T) {
	dir := base(t)
	name := newName("inherits")
	as(t, sidOf(name))
	list := wanted(ServiceWrites, true, service)
	some := sddl(administratorsSID, slices.Delete(slices.Clone(list), 2, 3)) + fmt.Sprintf("(A;;%#x;;;%s)", readControl, ownerRightsSID)
	for i := range list {
		list[i].flags = 0
	}
	var attempts []attempt
	for at, rights := range map[string]string{"nothing": sddl(administratorsSID, list), "no entry for the owner": some} {
		path := filepath.Join(dir, at)
		mkdir(t, path, rights)
		_ = root(t, path, ServiceWrites) // it passes the rule
		attempts = append(attempts, attempt{Do: "make", Path: filepath.Join(path, "plain")}, attempt{Do: "Create", Path: filepath.Join(path, "key")})
	}
	for i, got := range asService(t, dir, name, job{service, attempts}) {
		a := attempts[i]
		if a.Do == "make" { // Windows itself allows it
			if got != "" {
				t.Errorf("%s: %s", a.Path, got)
			}
			continue
		}
		if !strings.Contains(got, ErrRefused.Error()+": ") {
			t.Errorf("%s: %q, want a refusal", a.Path, got)
		}
		if _, err := os.Lstat(a.Path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s was left behind: %v", a.Path, err)
		}
	}
}

// TestAFolderThatAnotherAccountMade: everybody may make directories in
// ProgramData, also one with our name before the installation.
func TestAFolderThatAnotherAccountMade(t *testing.T) {
	dir := base(t)
	name := newName("early")
	early := filepath.Join(dir, "open", "state")
	mkdir(t, filepath.Dir(early), loose)
	got := asService(t, dir, name, job{ServiceSID, []attempt{{Do: "make a directory", Path: early}}})
	if got[0] != "" {
		t.Fatal(got[0])
	}
	refused(t, "made by another account", MakeDir(early, ServiceWrites), "owner is "+sidOf(name))
}
