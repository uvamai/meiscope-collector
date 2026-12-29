package winsectest

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/uvamai/meiscope-collector/internal/winservice"
)

// ServiceName is the name of the collector's service. Its account, and so what
// package winsec allows, depends on this name only.
const ServiceName = "MeiscopeCollector"

// Rights in the text form of Windows, without inheritance from above.
const (
	Loose = "O:BAG:SYD:P(A;OICI;FA;;;WD)"                 // everybody everything
	Admin = "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" // nobody else
)

// Funcs are what the service can do for a test, by name.
type Funcs map[string]func(args []string) (string, error)

// Call is one of them with its arguments.
type Call struct {
	Do   string
	Args []string
}

// Result is what it returned. An empty Err means that it worked.
type Result struct{ Out, Err string }

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Dir makes a directory in ProgramData that only administrators can change and
// everybody can read.
func Dir(t *testing.T) string {
	t.Helper()
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	check(t, err)
	if is, err := windows.Token(0).IsMember(admins); err != nil || !is {
		t.Skipf("needs an administrator (%v)", err)
	}
	data, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	check(t, err)
	dir := filepath.Join(data, fmt.Sprintf("winsectest-%d-%d", os.Getpid(), rand.Uint32())) //nolint:gosec // a name
	Mkdir(t, dir, Admin+"(A;OICI;0x1200a9;;;WD)")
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

// Mkdir makes a directory with the given owner and rights.
func Mkdir(t *testing.T, path, rights string) {
	t.Helper()
	p, err := windows.UTF16PtrFromString(path)
	check(t, err)
	check(t, windows.CreateDirectory(p, attributes(t, rights)))
}

// File makes a file with the given owner and rights.
func File(t *testing.T, path, rights, content string) {
	t.Helper()
	p, err := windows.UTF16PtrFromString(path)
	check(t, err)
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, attributes(t, rights), windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	f := os.NewFile(uintptr(h), path)
	_, err = f.WriteString(content)
	check(t, errors.Join(err, f.Close()))
}

// GiveFilesAway lets this process make files that belong to somebody else.
func GiveFilesAway(t *testing.T) {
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

// Rights returns owner and access list of path as text.
func Rights(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	check(t, err)
	return sd.String()
}

// Junction makes a junction at that leads to the directory to.
func Junction(t *testing.T, at, to string) {
	t.Helper()
	if out, err := exec.CommandContext(t.Context(), "cmd", "/c", "mklink", "/J", at, to).CombinedOutput(); err != nil { //nolint:gosec // paths of the test
		t.Fatalf("mklink: %v: %s", err, out)
	}
}

// Hold opens path so that nobody else can open it, or only to read.
func Hold(path string, share uint32) (release func(), err error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, share, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	return func() { _ = windows.CloseHandle(h) }, nil
}

const helperArg = "winsectest-helper"

type helper struct {
	funcs   Funcs
	in, out string
}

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
	var calls []Call
	if err := json.Unmarshal(b, &calls); err != nil {
		return err
	}
	results := make([]Result, len(calls))
	for i, c := range calls {
		do := h.funcs[c.Do]
		if do == nil {
			return errors.New("no function " + c.Do)
		}
		out, err := do(c.Args)
		results[i].Out = out
		if err != nil {
			results[i].Err = err.Error()
		}
	}
	if b, err = json.Marshal(results); err != nil {
		return err
	}
	return os.WriteFile(h.out, b, 0o600)
}

// Main is for TestMain: the service is the test program itself.
func Main(m *testing.M, funcs Funcs) {
	if len(os.Args) == 4 && os.Args[1] == helperArg {
		if err := svc.Run("", helper{funcs, os.Args[2], os.Args[3]}); err != nil {
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

// AsService makes the calls as the collector's service, with its type and its one
// privilege, and returns when it has ended.
func AsService(t *testing.T, dir string, calls ...Call) []Result {
	t.Helper()
	return Start(t, dir, calls...)()
}

// Start is AsService without waiting: wait does that. The service is
// installed for a moment. Tests of several packages run at the same time and
// take turns with its name.
func Start(t *testing.T, dir string, calls ...Call) (wait func() []Result) {
	t.Helper()
	drop := filepath.Join(dir, fmt.Sprintf("drop-%d", rand.Uint32())) //nolint:gosec // a name
	Mkdir(t, drop, Loose)
	in, out, exe := filepath.Join(drop, "calls.json"), filepath.Join(drop, "results.json"), filepath.Join(drop, "helper.exe")
	b, err := json.Marshal(calls)
	check(t, err)
	check(t, os.WriteFile(in, b, 0o600))
	self, err := os.Executable()
	check(t, err)
	b, err = os.ReadFile(self) //nolint:gosec // this program
	check(t, err)
	check(t, os.WriteFile(exe, b, 0o600)) //nolint:gosec // as above

	m, err := mgr.Connect()
	check(t, err)
	var s *mgr.Service
	for end := time.Now().Add(5 * time.Minute); ; time.Sleep(200 * time.Millisecond) {
		s, err = m.CreateService(ServiceName, exe, mgr.Config{ServiceStartName: `NT SERVICE\` + ServiceName, StartType: mgr.StartManual}, helperArg, in, out)
		if err == nil {
			break
		}
		taken := errors.Is(err, windows.ERROR_SERVICE_EXISTS) || errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) || errors.Is(err, windows.ERROR_DUPLICATE_SERVICE_NAME)
		if !taken || time.Now().After(end) {
			t.Fatal(err)
		}
	}
	if err := winservice.Restrict(s); err != nil {
		t.Fatal(errors.Join(err, s.Delete()))
	}
	remove := func() { check(t, errors.Join(s.Delete(), s.Close(), m.Disconnect())) }
	if err := s.Start(); err != nil {
		remove()
		t.Fatal(err)
	}
	return func() []Result {
		t.Helper()
		for end := time.Now().Add(2 * time.Minute); ; time.Sleep(50 * time.Millisecond) {
			st, err := s.Query()
			if err == nil && st.State == svc.Stopped {
				break
			}
			if err != nil || time.Now().After(end) {
				remove()
				t.Fatalf("the service did not end: %v", err)
			}
		}
		remove()
		// Its process ends a moment later; until then its program stays.
		for end := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			err := os.Remove(exe) //nolint:gosec // as above
			if err == nil {
				break
			}
			if time.Now().After(end) {
				t.Fatal(err)
			}
		}
		b, err := os.ReadFile(out) //nolint:gosec // a path of the test
		if err != nil {
			why, _ := os.ReadFile(out + ".error") //nolint:gosec // as above
			t.Fatalf("no results: %v: %s", err, why)
		}
		var r []Result
		check(t, json.Unmarshal(b, &r))
		if len(r) != len(calls) {
			t.Fatalf("%d results, want %d", len(r), len(calls))
		}
		return r
	}
}
