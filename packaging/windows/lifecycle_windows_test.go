//go:build msi

package windows

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/settings"
	"github.com/uvamai/meiscope-collector/internal/winsec"
	"github.com/uvamai/meiscope-collector/internal/winsec/winsectest"
	"github.com/uvamai/meiscope-collector/internal/winservice"
)

// msiexec runs Windows Installer without windows and returns its exit code and log.
func msiexec(t *testing.T, args ...string) (code int, log string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "msi.log")
	start := time.Now()
	err := exec.CommandContext(t.Context(), "msiexec", append(args, "/qn", "/l*v", file)...).Run() //nolint:gosec // an MSI of this repository
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatal(err)
		}
		code = exit.ExitCode()
	}
	b, err := os.ReadFile(file) //nolint:gosec // a path of the test
	must(t, err)
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	log = string(utf16.Decode(u))
	t.Logf("msiexec %s: code %d after %v", strings.Join(args, " "), code, time.Since(start).Round(100*time.Millisecond))
	if dir := os.Getenv("MEISCOPE_MSI_LOGS"); dir != "" { // to keep them
		must(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("%s-%d.log", t.Name(), start.UnixMilli())), b, 0o600)) //nolint:gosec // a log in the folder of the test run
	}
	return code, log
}

// machine is this machine, which has no collector before and after the test.
type machine struct {
	t                   *testing.T
	program, data       string
	state, logs, config string
	seen                int // the newest event so far
}

// newMachine makes sure that nothing of a collector is here, and leaves nothing.
func newMachine(t *testing.T) *machine {
	t.Helper()
	files, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	must(t, err)
	state := identity.DefaultDir()
	data := filepath.Dir(state)
	m := &machine{
		t: t, program: filepath.Join(files, "Meiscope Collector", "meiscope-collector.exe"),
		data: data, state: state, logs: filepath.Join(data, "logs"), config: filepath.Join(data, settings.File),
	}
	if !gone(data) || !gone(m.program) || m.serviceState() != "none" {
		t.Fatal("this test needs a machine without a collector")
	}
	t.Cleanup(func() {
		msi, next, broken := msis(t)
		for _, p := range []string{broken, next, msi} {
			_ = exec.CommandContext(context.Background(), "msiexec", "/x", p, "/qn").Run() //nolint:gosec // an MSI of this repository
		}
		_ = os.RemoveAll(data)
		if !gone(m.program) || m.serviceState() != "none" {
			t.Error("the collector is still on the machine")
		}
	})
	m.events()
	return m
}

// do runs Windows Installer, which must end with the code, and returns its log.
func (m *machine) do(want int, args ...string) string {
	m.t.Helper()
	code, log := msiexec(m.t, args...)
	if code != want {
		m.t.Fatalf("%q: code %d, want %d\n%s", args, code, want, tail(log))
	}
	return log
}

func tail(log string) string { return log[max(0, len(log)-6000):] }

func (m *machine) service(do func(s *mgr.Service)) (there bool) {
	m.t.Helper()
	c, err := mgr.Connect()
	must(m.t, err)
	defer func() { _ = c.Disconnect() }()
	s, err := c.OpenService(winservice.Name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return false
	}
	must(m.t, err)
	defer func() { _ = s.Close() }()
	do(s)
	return true
}

func (m *machine) serviceState() string {
	m.t.Helper()
	state := ""
	if !m.service(func(s *mgr.Service) {
		q, err := s.Query()
		must(m.t, err)
		state = map[svc.State]string{svc.Running: "running", svc.Stopped: "stopped"}[q.State]
		if state == "" {
			state = fmt.Sprint("state ", q.State)
		}
	}) {
		return "none"
	}
	return state
}

// works reports whether the installed program is the collector: it says its version.
func (m *machine) works(when string) {
	m.t.Helper()
	if out, err := exec.CommandContext(m.t.Context(), m.program, "version").CombinedOutput(); err != nil || !strings.HasPrefix(string(out), "meiscope-collector ") { //nolint:gosec // the installed program
		m.t.Errorf("%s: the program says %q, %v", when, out, err)
	}
}

// inList reports whether Windows has exactly this version in its list, and no other
// one; none stands for no collector.
func (m *machine) inList(when, want string) {
	m.t.Helper()
	if got := strings.Join(m.installed(), " and "); got != want {
		m.t.Errorf("%s: installed is %q, want %q", when, got, want)
	}
}

func (m *machine) installed() []string {
	m.t.Helper()
	const list = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, list, registry.READ)
	must(m.t, err)
	defer func() { _ = k.Close() }()
	names, err := k.ReadSubKeyNames(-1)
	must(m.t, err)
	var versions []string
	for _, n := range names {
		p, err := registry.OpenKey(k, n, registry.READ)
		must(m.t, err)
		if name, _, err := p.GetStringValue("DisplayName"); err == nil && name == "Meiscope Collector" {
			v, _, err := p.GetStringValue("DisplayVersion")
			must(m.t, err)
			versions = append(versions, v)
		}
		_ = p.Close()
	}
	return versions
}

// productVersion is the version that an MSI has.
func productVersion(t *testing.T, path string) string {
	t.Helper()
	return rows(t, openDatabase(t, path), "SELECT `Value` FROM `Property` WHERE `Property` = 'ProductVersion'", 1)[0][0]
}

var (
	eventRecord = regexp.MustCompile(`<EventRecordID>(\d+)</EventRecordID>`)
	eventNumber = regexp.MustCompile(`<EventID[^>]*>(\d+)</EventID>`)
)

// events are the numbers of our events since the last call, oldest first.
func (m *machine) events() (ids []uint32) {
	m.t.Helper()
	q := fmt.Sprintf("*[System[Provider[@Name='%s'] and EventRecordID>%d]]", winservice.Name, m.seen)
	out, err := exec.CommandContext(m.t.Context(), "wevtutil", "qe", "Application", "/q:"+q, "/f:xml").CombinedOutput() //nolint:gosec // a constant query
	if err != nil {
		m.t.Fatalf("%v: %s", err, out)
	}
	numbers := eventNumber.FindAllStringSubmatch(string(out), -1)
	for n, r := range eventRecord.FindAllStringSubmatch(string(out), -1) {
		m.seen, _ = strconv.Atoi(r[1])
		id, _ := strconv.Atoi(numbers[n][1])
		ids = append(ids, uint32(id)) //nolint:gosec // small
	}
	return ids
}

func (m *machine) wantEvent(want winservice.Event) {
	m.t.Helper()
	var all []uint32
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if all = append(all, m.events()...); slices.Contains(all, want.ID) {
			return
		}
	}
	m.t.Errorf("events %v, want %d", all, want.ID)
}

// status is the collector id that the running service gives, or none.
func (m *machine) status() string {
	m.t.Helper()
	client := &http.Client{Transport: &http.Transport{}, Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		r, err := client.Get("http://" + platform.DefaultHealthAddr + "/status") //nolint:noctx // of this machine
		if err != nil {
			continue
		}
		var st struct {
			CollectorID string `json:"collector_id"`
		}
		if r.StatusCode == http.StatusOK {
			err = json.NewDecoder(r.Body).Decode(&st)
			must(m.t, err)
		}
		_ = r.Body.Close()
		return st.CollectorID
	}
	m.t.Error("the service does not answer")
	return ""
}

// put leaves one file of our own in the state, the logs and the settings.
func (m *machine) put() {
	m.t.Helper()
	must(m.t, os.WriteFile(filepath.Join(m.state, "marker"), []byte("state"), 0o600))
	must(m.t, os.WriteFile(filepath.Join(m.logs, "marker"), []byte("logs"), 0o600))
	must(m.t, os.WriteFile(m.config, []byte("# mine\r\nMEISCOPE_LOG_LEVEL=info\r\n"), 0o600))
}

// kept reports whether put is still there.
func (m *machine) kept(when string) {
	m.t.Helper()
	for path, want := range map[string]string{filepath.Join(m.state, "marker"): "state", filepath.Join(m.logs, "marker"): "logs", m.config: "# mine\r\nMEISCOPE_LOG_LEVEL=info\r\n"} {
		if b, err := os.ReadFile(path); err != nil || string(b) != want { //nolint:gosec // a path of the test
			m.t.Errorf("%s: %s is not kept: %q, %v", when, path, b, err)
		}
	}
}

// runs reports whether the service is there as the installer makes it, and runs.
func (m *machine) runs(when string) {
	m.t.Helper()
	if s := m.serviceState(); s != "running" {
		m.t.Errorf("%s: the service is %s", when, s)
	}
	m.service(func(s *mgr.Service) {
		c, err := s.Config()
		must(m.t, err)
		if c.ServiceStartName != winservice.Account || c.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS || c.StartType != mgr.StartAutomatic || !c.DelayedAutoStart ||
			c.BinaryPathName != winservice.CommandLine(m.program) || c.SidType != windows.SERVICE_SID_TYPE_RESTRICTED {
			m.t.Errorf("%s: the service is %+v", when, c)
		}
		buf := make([]uint16, 1024)
		var n uint32
		must(m.t, windows.QueryServiceConfig2(s.Handle, windows.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, (*byte)(unsafe.Pointer(&buf[0])), uint32(2*len(buf)), &n)) //nolint:gosec // the call needs the address
		if all := windows.UTF16ToString(buf[4:]); all != winservice.Privilege {                                                                                     // the text follows the pointer to it
			m.t.Errorf("%s: the privileges are %q", when, all)
		}
	})
}

func hasAll(t *testing.T, when, log string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(log, w) {
			t.Errorf("%s: the installer log does not say %q", when, w)
		}
	}
}

const (
	wayBack    = "The way back to an older version: remove this one without DELETESTATE=1, then install the older MSI. State, logs and settings stay."
	stays      = "The state, the logs and the settings of the collector stay in C:\\ProgramData\\Meiscope Collector. To delete them too, remove the collector with DELETESTATE=1."
	goes       = "the settings of the collector in C:\\ProgramData\\Meiscope Collector are deleted at the end. The collector then needs a new enrolment, also when Windows takes this removal back after that."
	noRollback = "Nothing was changed. Rollback of Windows Installer is switched off"
)

// enrol enrols the installed collector with a fake core, and returns when its service
// says that it is enrolled.
func (m *machine) enrol() {
	m.t.Helper()
	old := enroltest.Platform
	enroltest.Platform = enrol.Platform{OS: "windows", Arch: "amd64", Package: "msi"}
	m.t.Cleanup(func() { enroltest.Platform = old })
	core := enroltest.NewCore(m.t)
	pem, err := os.ReadFile(core.CAFile(m.t.TempDir()))
	must(m.t, err)
	dir := winsectest.Dir(m.t)
	ca, code := filepath.Join(dir, "core-ca.pem"), filepath.Join(dir, "code")
	winsectest.File(m.t, ca, winsectest.Admin, string(pem))
	winsectest.File(m.t, code, winsectest.Admin, "mse1_installed_token\n")
	out, err := exec.CommandContext(m.t.Context(), m.program, "enrol", "--name", enroltest.Name, "--core-url", core.URL, "--ca-bundle", ca, "--token-file", code).CombinedOutput() //nolint:gosec // the installed program
	if err != nil || !strings.Contains(string(out), "is running and enrolled") {
		m.t.Fatalf("enrol: %v\n%s", err, out)
	}
	m.enrolled("enrol")
}

func (m *machine) enrolled(when string) {
	m.t.Helper()
	if id := m.status(); id != enroltest.CollectorID {
		m.t.Errorf("%s: the collector id is %q, want %s", when, id, enroltest.CollectorID)
	}
}

// programFolder reports whether only the system and administrators can change the
// folder of the program and what is in it.
func (m *machine) programFolder() {
	m.t.Helper()
	const system, admins, installer, creator = "S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", "S-1-3-0"
	const change = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES | 0x40 | // to delete what is in a folder
		windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL
	dir := filepath.Dir(m.program)
	entries, err := os.ReadDir(dir)
	must(m.t, err)
	paths := []string{dir}
	for _, e := range entries {
		paths = append(paths, filepath.Join(dir, e.Name()))
	}
	if len(paths) != 6 {
		m.t.Errorf("in the folder of the program: %q", paths)
	}
	for _, path := range paths {
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		must(m.t, err)
		owner, _, err := sd.Owner()
		must(m.t, err)
		if o := owner.String(); o != system && o != admins && o != installer {
			m.t.Errorf("%s belongs to %s", path, o)
		}
		list, _, err := sd.DACL()
		must(m.t, err)
		if list == nil {
			m.t.Fatalf("%s has no access list", path)
		}
		for i := range uint32(list.AceCount) {
			var ace *windows.ACCESS_ALLOWED_ACE
			must(m.t, windows.GetAce(list, i, &ace))
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String() //nolint:gosec // the entry ends with the SID
			mine := sid == system || sid == admins || sid == installer || sid == creator && ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0
			if ace.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE && ace.Mask&change != 0 && !mine {
				m.t.Errorf("%s: %s may change it (%#x)", path, sid, ace.Mask)
			}
		}
	}
}

// setValue sets a value of the registry and returns what takes it back.
func setValue(t *testing.T, path, name string, set func(k registry.Key) error) (undo func()) {
	t.Helper()
	k, existed, err := registry.CreateKey(registry.LOCAL_MACHINE, path, registry.ALL_ACCESS)
	must(t, err)
	must(t, set(k))
	return func() {
		_ = k.DeleteValue(name)
		_ = k.Close()
		if !existed {
			_ = registry.DeleteKey(registry.LOCAL_MACHINE, path)
		}
	}
}

// TestMSILifeCycle: installation, repair, update, downgrade and both removals on one
// machine, with an enrolled collector. What a customer has stays until a removal with
// DELETESTATE=1.
func TestMSILifeCycle(t *testing.T) {
	msi, next, _ := msis(t)
	this, higher := productVersion(t, msi), productVersion(t, next)
	m := newMachine(t)

	hasAll(t, "installation", m.do(0, "/i", msi), wayBack)
	m.runs("installation")
	m.inList("installation", this)
	m.programFolder()
	for path, rule := range map[string]winsec.Rule{m.data: winsec.ServiceReads, m.state: winsec.ServiceWrites, m.logs: winsec.ServiceWrites} {
		r, err := winsec.OpenRoot(path, rule)
		must(t, err)
		_ = r.Close()
	}
	m.wantEvent(winservice.NotEnrolled)
	show := "(Get-WinEvent -MaxEvents 1 -FilterHashtable @{LogName='Application';ProviderName='" + winservice.Name + "';Id=10}).Message"
	if out, err := exec.CommandContext(t.Context(), "powershell", "-NoProfile", "-Command", show).CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != winservice.NotEnrolled.Text { //nolint:gosec // a constant
		t.Errorf("Windows shows the event as %q, %v", out, err)
	}
	m.enrol()
	m.put()

	m.do(0, "/fa", msi, "DELETESTATE=1")
	m.runs("repair")
	m.kept("repair")
	m.enrolled("repair")

	// An update, also over a program that somebody has changed.
	m.service(func(s *mgr.Service) {
		_, err := s.Control(svc.Stop)
		must(t, err)
	})
	for end := time.Now().Add(30 * time.Second); os.WriteFile(m.program, []byte("changed"), 0o600) != nil; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the program is still in use")
		}
	}
	hasAll(t, "update", m.do(0, "/i", next, "DELETESTATE=1"), wayBack)
	m.works("update")
	m.runs("update")
	m.inList("update", higher)
	m.kept("update")
	m.enrolled("update")

	hasAll(t, "downgrade", m.do(1603, "/i", msi), "A newer version of the Meiscope collector is already installed.")
	m.runs("downgrade")
	m.inList("downgrade", higher)

	// The way back to the older version, as the text of the installer says.
	hasAll(t, "removal", m.do(0, "/x", next), stays)
	m.removed("removal")
	m.kept("removal")
	m.do(0, "/i", msi)
	m.runs("the way back")
	m.kept("the way back")
	m.enrolled("the way back")

	// Without rollback a removal that deletes stops, whoever switched rollback off.
	const policy = `SOFTWARE\Policies\Microsoft\Windows\Installer`
	nothing := func(when string, args ...string) {
		t.Helper()
		hasAll(t, when, m.do(1603, args...), noRollback)
		m.runs(when)
		m.inList(when, this)
		m.kept(when)
		m.enrolled(when)
	}
	nothing("rollback off", "/x", msi, "DELETESTATE=1", "DISABLEROLLBACK=1")
	undo := setValue(t, policy, "DisableRollback", func(k registry.Key) error { return k.SetDWordValue("DisableRollback", 1) })
	defer undo()
	nothing("rollback off by policy", "/x", msi, "DELETESTATE=1")
	undo()
	hasAll(t, "removal without rollback", m.do(0, "/x", msi, "DISABLEROLLBACK=1"), stays)
	m.removed("removal without rollback")
	m.kept("removal without rollback")

	m.do(0, "/i", msi)
	m.runs("installation over the state")
	m.enrolled("installation over the state")
	m.events()
	hasAll(t, "removal with DELETESTATE=1", m.do(0, "/x", msi, "DELETESTATE=1"), goes)
	m.removed("removal with DELETESTATE=1")
	m.wantEvent(winservice.StateDeleted)
	if !gone(m.data) {
		t.Error("the data folder is still there after a removal with DELETESTATE=1")
	}
}

// removed reports whether everything of the installer is gone.
func (m *machine) removed(when string) {
	m.t.Helper()
	m.inList(when, "")
	if s := m.serviceState(); s != "none" {
		m.t.Errorf("%s: the service is %s", when, s)
	}
	if !gone(filepath.Dir(m.program)) {
		m.t.Errorf("%s: the folder of the program is still there", when)
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\EventLog\Application\`+winservice.Name, registry.READ); err == nil {
		_ = k.Close()
		m.t.Errorf("%s: the source of the events is still registered", when)
	}
}

// TestMSIRemovalNamesWhatStays: a file of the state that cannot be deleted is named in
// the event log, and the removal goes on.
func TestMSIRemovalNamesWhatStays(t *testing.T) {
	msi, _, _ := msis(t)
	m := newMachine(t)
	m.do(0, "/i", msi)
	m.put()
	held := filepath.Join(m.state, "marker")
	release, err := winsectest.Hold(held, windows.FILE_SHARE_READ)
	must(t, err)
	defer release()
	m.events()
	m.do(0, "/x", msi, "DELETESTATE=1")
	m.removed("removal")
	m.wantEvent(winservice.StateNotDeleted)
	show := "(Get-WinEvent -MaxEvents 1 -LogName Application -FilterXPath \"*[System[Provider[@Name='" + winservice.Name + "'] and EventID=54]]\").Properties[0].Value"
	if out, err := exec.CommandContext(t.Context(), "powershell", "-NoProfile", "-Command", show).CombinedOutput(); err != nil || !strings.Contains(string(out), held) { //nolint:gosec // a constant
		t.Errorf("the event does not name the file: %q, %v", out, err)
	}
	if gone(held) || !gone(m.logs) || !gone(m.config) {
		t.Errorf("the held file is gone: %v, the logs: %v, the settings: %v", gone(held), gone(m.logs), gone(m.config))
	}
}

// TestMSIFailedUpdate: an update that fails leaves the old version, which runs as
// before. One whose service does not start stays, and says how to go back.
func TestMSIFailedUpdate(t *testing.T) {
	msi, next, broken := msis(t)
	this, higher := productVersion(t, msi), productVersion(t, next)
	m := newMachine(t)
	m.do(0, "/i", msi)
	m.enrol()
	m.put()
	old := func(when string) {
		t.Helper()
		m.inList(when, this)
		m.works(when)
		m.runs(when)
		m.enrolled(when)
	}

	m.do(1603, "/i", broken)
	old("an update that cannot prepare the service")
	m.kept("an update that cannot prepare the service")

	// A setting or a folder that is refused: nothing is stopped, and the event says why.
	var pid uint32
	m.service(func(s *mgr.Service) {
		q, err := s.Query()
		must(t, err)
		pid = q.ProcessId
	})
	good, err := os.ReadFile(m.config)
	must(t, err)
	untouched := func(when string, want winservice.Event) {
		t.Helper()
		m.events()
		m.do(1603, "/i", next)
		m.wantEvent(want)
		m.do(1603, "/fa", msi)
		old(when)
		m.service(func(s *mgr.Service) {
			if q, err := s.Query(); err != nil || q.ProcessId != pid {
				t.Errorf("%s: the service was restarted: %+v, %v", when, q, err)
			}
		})
	}
	must(t, os.WriteFile(m.config, []byte("MEISCOPE_NONE=synthetic\r\n"), 0o600))
	untouched("a refused setting", winservice.PrepareSettings)
	must(t, os.WriteFile(m.config, good, 0o600)) //nolint:gosec // the settings file of the test installation
	rights := winsectest.Rights(t, m.logs)
	setRights(t, m.logs, winsectest.Loose)
	untouched("a folder that others may change", winservice.PrepareFailed)
	setRights(t, m.logs, rights)

	// The service refuses to start: a variable that would write passwords to its log.
	undo := setValue(t, `SYSTEM\CurrentControlSet\Services\`+winservice.Name, "Environment", func(k registry.Key) error {
		return k.SetStringsValue("Environment", []string{"GODEBUG=http2debug=1"})
	})
	m.events()
	hasAll(t, "a start that fails", m.do(0, "/i", next), wayBack)
	m.wantEvent(winservice.StartFailed)
	m.inList("a start that fails", higher)
	m.works("a start that fails")
	m.kept("a start that fails")
	if s := m.serviceState(); s == "running" || s == "none" {
		t.Errorf("a start that fails: the service is %s", s)
	}
	undo()

	// And the way back.
	hasAll(t, "the way back", m.do(0, "/x", next), stays)
	m.do(0, "/i", msi)
	old("the way back")
	m.kept("the way back")
}

// TestMSIFolderIsFixed: nobody chooses the folder of the program. A property that asks
// for another one is refused, and what else might move it does not.
func TestMSIFolderIsFixed(t *testing.T) {
	msi, _, _ := msis(t)
	m := newMachine(t)
	other := filepath.Join(t.TempDir(), "elsewhere")
	hasAll(t, "INSTALLFOLDER", m.do(1603, "/i", msi, "INSTALLFOLDER="+other), `The Meiscope collector installs only into C:\Program Files\Meiscope Collector\.`)
	m.removed("INSTALLFOLDER")
	if !gone(other) || !gone(m.data) {
		t.Error("the refused installation left something")
	}
	m.do(0, "/i", msi, "TARGETDIR="+other, "PROGRAMFOLDER="+other, "ROOTDRIVE="+filepath.VolumeName(other)+`\`)
	m.runs("TARGETDIR")
	m.programFolder()
	if !gone(other) {
		t.Error("something is in the other folder")
	}
}

func setRights(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	must(t, err)
	list, _, err := sd.DACL()
	must(t, err)
	must(t, windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, list, nil))
}
