//go:build msi

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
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
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/settings"
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/winsec"
	"github.com/uvamai/meiscope-collector/internal/winsec/winsectest"
	"github.com/uvamai/meiscope-collector/internal/winservice"
)

// Variables of the service under test. The program does not know them.
const (
	testCrash = "COLLECTOR_TEST_CRASH"
	testHang  = "COLLECTOR_TEST_HANG"
)

// TestMain: this test program is also the installed collector. With a command
// instead of a flag it is the program and runs no test.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && !strings.HasPrefix(os.Args[1], "-") {
		if os.Getenv(testCrash) != "" {
			go func() { time.Sleep(3 * time.Second); panic("synthetic crash") }()
		}
		if os.Getenv(testHang) != "" {
			settingsFrom = func(func(string) string) (func(string) string, []string, error) {
				return func(name string) string {
					if name == envStateDir { // only the running collector asks for it, not the start
						select {}
					}
					return ""
				}, nil, nil
			}
		}
		main()
	}
	os.Exit(m.Run())
}

type installedService struct {
	*mgr.Service
	t          *testing.T
	exe, outer string
	seen       int  // the newest event before the step; -1: not looked yet
	deleted    bool // the test has deleted the service itself
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// install makes the service as the installer will.
func install(t *testing.T) *installedService {
	t.Helper()
	outer := installDir()
	if _, err := os.Lstat(outer); err == nil {
		t.Fatalf("%s is there: this test needs a machine without a collector", outer)
	}
	dir := filepath.Join(winsectest.Dir(t), "Meiscope Collector")
	must(t, os.Mkdir(dir, 0o700))
	self, err := os.Executable()
	must(t, err)
	b, err := os.ReadFile(self) //nolint:gosec // this program
	must(t, err)
	exe := filepath.Join(dir, "meiscope-collector.exe")
	must(t, os.WriteFile(exe, b, 0o600)) //nolint:gosec // as above

	m, err := mgr.Connect()
	must(t, err)
	s, err := m.CreateService(winservice.Name, exe, mgr.Config{ServiceStartName: winservice.Account, StartType: mgr.StartManual}, "service", "run")
	must(t, err)
	i := &installedService{Service: s, t: t, exe: exe, outer: outer, seen: -1}
	t.Cleanup(func() {
		_ = s.SetRecoveryActionsOnNonCrashFailures(false)
		_ = s.ResetRecoveryActions()
		_, _ = s.Control(svc.Stop)
		i.waitFor(svc.Stopped, time.Minute)
		var deleted error
		if !i.deleted {
			deleted = s.Delete()
		}
		if err := errors.Join(deleted, s.Close(), m.Disconnect(), os.RemoveAll(outer)); err != nil {
			t.Error(err)
		}
		for end := time.Now().Add(30 * time.Second); os.Remove(exe) != nil; { // its process ends a moment later
			if time.Now().After(end) {
				t.Error("the program is still in use")
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	})
	i.newEvents() // those of other runs, whose texts can be older
	return i
}

func (i *installedService) waitFor(want svc.State, limit time.Duration) svc.Status {
	i.t.Helper()
	for end := time.Now().Add(limit); ; time.Sleep(50 * time.Millisecond) {
		q, err := i.Query()
		if err == nil && q.State == want {
			return q
		}
		if err != nil || time.Now().After(end) {
			i.t.Fatalf("state %d after %v, want %d (%v)\n%s", q.State, limit, want, err, i.log())
		}
	}
}

func (i *installedService) log() string {
	b, _ := os.ReadFile(filepath.Join(i.outer, logDir, logFile)) //nolint:gosec // a path of the test
	return string(b)
}

var (
	eventRecord = regexp.MustCompile(`<EventRecordID>(\d+)</EventRecordID>`)
	eventNumber = regexp.MustCompile(`<EventID[^>]*>(\d+)</EventID>`)
	eventLevel  = regexp.MustCompile(`<Level>(\d+)</Level>`)
	eventData   = regexp.MustCompile(`<Data>([^<]*)</Data>`)
)

// newEvents returns the numbers of the events since the last call, oldest first.
func (i *installedService) newEvents() []uint32 {
	i.t.Helper()
	mine := i.seen >= 0
	i.seen = max(i.seen, 0)
	q := fmt.Sprintf("*[System[Provider[@Name='%s'] and EventRecordID>%d]]", winservice.Name, i.seen)
	out, err := exec.CommandContext(i.t.Context(), "wevtutil", "qe", "Application", "/q:"+q, "/f:xml").CombinedOutput() //nolint:gosec // a constant query
	if err != nil {
		i.t.Fatalf("%v: %s", err, out)
	}
	texts, levels := map[string]string{}, map[string]string{}
	for _, e := range winservice.Events() {
		id := strconv.Itoa(int(e.ID))
		texts[id] = e.Text
		levels[id] = map[winservice.Level]string{winservice.Error: "2", winservice.Warning: "3", winservice.Info: "4"}[e.Level]
	}
	var ids []uint32
	numbers, data := eventNumber.FindAllStringSubmatch(string(out), -1), eventData.FindAllStringSubmatch(string(out), -1)
	level := eventLevel.FindAllStringSubmatch(string(out), -1)
	for n, r := range eventRecord.FindAllStringSubmatch(string(out), -1) {
		record, _ := strconv.Atoi(r[1])
		i.seen = max(i.seen, record)
		id, _ := strconv.Atoi(numbers[n][1])
		ids = append(ids, uint32(id)) //nolint:gosec // small
		if number := numbers[n][1]; mine && (data[n][1] != texts[number] || level[n][1] != levels[number]) {
			i.t.Errorf("event %d has the level %s and the text %q", id, level[n][1], data[n][1])
		}
	}
	return ids
}

func (i *installedService) wantEvents(want ...winservice.Event) {
	i.t.Helper()
	var ids []uint32
	for _, e := range want {
		ids = append(ids, e.ID)
	}
	var got []uint32
	for end := time.Now().Add(10 * time.Second); len(got) < len(ids) && time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		got = append(got, i.newEvents()...)
	}
	if !slices.Equal(got, ids) {
		i.t.Errorf("events %v, want %v\n%s", got, ids, i.log())
	}
}

func (i *installedService) command(args ...string) (string, error) {
	out, err := exec.CommandContext(i.t.Context(), i.exe, args...).CombinedOutput() //nolint:gosec // this program
	return string(out), err
}

func (i *installedService) prepare() {
	i.t.Helper()
	if out, err := i.command("service", "prepare"); err != nil || !strings.Contains(out, "is ready") {
		i.t.Fatalf("%v: %s", err, out)
	}
}

// refused starts the service, which must end with the event.
func (i *installedService) refused(name string, want winservice.Event) {
	i.t.Helper()
	if err := i.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_SPECIFIC_ERROR) {
		i.t.Errorf("%s: %v", name, err)
		return
	}
	q := i.waitFor(svc.Stopped, 30*time.Second)
	if q.ServiceSpecificExitCode != want.ID {
		i.t.Errorf("%s: ended with %d (%d), want %d\n%s", name, q.ServiceSpecificExitCode, q.Win32ExitCode, want.ID, i.log())
	}
	if want == winservice.PortTaken || want == winservice.NoAddress { // it did start
		if !strings.Contains(i.log(), "the collector ended with an error") {
			i.t.Errorf("%s: the log does not say why it ended:\n%s", name, i.log())
		}
		i.wantEvents(winservice.Started, winservice.NotEnrolled, want)
		return
	}
	i.wantEvents(want)
}

func (i *installedService) stopNow() (took time.Duration, q svc.Status) {
	i.t.Helper()
	start := time.Now()
	_, err := i.Control(svc.Stop)
	must(i.t, err)
	q = i.waitFor(svc.Stopped, time.Minute)
	return time.Since(start), q
}

func (i *installedService) account(name string) {
	i.t.Helper()
	p, err := windows.UTF16PtrFromString(name)
	must(i.t, err)
	const same = windows.SERVICE_NO_CHANGE
	must(i.t, windows.ChangeServiceConfig(i.Handle, same, same, same, nil, nil, nil, nil, p, nil, nil))
}

func (i *installedService) privileges(names ...string) {
	i.t.Helper()
	var list []uint16
	for _, n := range names {
		u, err := windows.UTF16FromString(n)
		must(i.t, err)
		list = append(list, u...)
	}
	list = append(list, 0)
	info := struct{ p *uint16 }{&list[0]}
	must(i.t, windows.ChangeServiceConfig2(i.Handle, windows.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, (*byte)(unsafe.Pointer(&info)))) //nolint:gosec // the call needs the address
}

func (i *installedService) sidType(kind uint32) {
	i.t.Helper()
	must(i.t, windows.ChangeServiceConfig2(i.Handle, windows.SERVICE_CONFIG_SERVICE_SID_INFO, (*byte)(unsafe.Pointer(&kind)))) //nolint:gosec // as above
}

// environment gives the process of the service variables of its own.
func (i *installedService) environment(vars ...string) {
	i.t.Helper()
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+winservice.Name, registry.SET_VALUE)
	must(i.t, err)
	defer func() { _ = k.Close() }()
	if len(vars) == 0 {
		must(i.t, k.DeleteValue("Environment"))
		return
	}
	must(i.t, k.SetStringsValue("Environment", vars))
}

// loosen lets everybody change path, and undo takes that back.
func loosen(t *testing.T, path string) (undo func()) {
	t.Helper()
	const what = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	set := func(sddl string) {
		t.Helper()
		sd, err := windows.SecurityDescriptorFromString(sddl)
		must(t, err)
		list, _, err := sd.DACL()
		must(t, err)
		must(t, windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, what, nil, nil, list, nil))
	}
	before := winsectest.Rights(t, path)
	set(winsectest.Loose)
	return func() { t.Helper(); set(before) }
}

// TestInstalledProgramAsService is the service from its installation to its
// removal, with the real folders.
func TestInstalledProgramAsService(t *testing.T) {
	i := install(t)
	state, logs, file := identity.DefaultDir(), filepath.Join(i.outer, logDir), filepath.Join(i.outer, settings.File)

	if out, err := i.command("service", "run"); err == nil || !strings.Contains(out, "only Windows starts this command") {
		t.Errorf("started by hand: %v: %s", err, out)
	}
	i.refused("not prepared", winservice.Privileges)

	// prepare changes nothing when something is not ours.
	nothing := func(name, want string) {
		t.Helper()
		if out, err := i.command("service", "prepare"); err == nil || !strings.Contains(out, want) {
			t.Errorf("%s: %v: %s", name, err, out)
		}
		c, err := i.Config()
		must(t, err)
		if c.SidType != windows.SERVICE_SID_TYPE_NONE {
			t.Errorf("%s: the service was changed", name)
		}
	}
	i.account("LocalSystem")
	nothing("another account", "LocalSystem")
	if _, err := os.Lstat(i.outer); err == nil {
		t.Error("the folder was made for a service that is not ours")
	}
	i.account(winservice.Account)
	for name, content := range map[string]string{"empty": "", "filled": "somebody's"} {
		winsectest.Mkdir(t, i.outer, winsectest.Loose)
		if content != "" {
			winsectest.File(t, filepath.Join(i.outer, settings.File), winsectest.Loose, content)
		}
		before := winsectest.Rights(t, i.outer)
		nothing("a folder that somebody made, "+name, "it was not changed")
		if after := winsectest.Rights(t, i.outer); after != before {
			t.Errorf("%s: the rights were changed: %s, before %s", name, after, before)
		}
		if _, err := os.Lstat(state); err == nil {
			t.Errorf("%s: a folder was made in it", name)
		}
		must(t, os.RemoveAll(i.outer))
	}

	i.prepare()
	first := winsectest.Rights(t, i.outer) + winsectest.Rights(t, state) + winsectest.Rights(t, logs) + winsectest.Rights(t, file)
	mine := "MEISCOPE_LOG_LEVEL=info\r\n"
	must(t, os.WriteFile(file, []byte(mine), 0o600))
	i.prepare()
	if again := winsectest.Rights(t, i.outer) + winsectest.Rights(t, state) + winsectest.Rights(t, logs) + winsectest.Rights(t, file); again != first {
		t.Errorf("the second time it changed rights:\n%s\n%s", first, again)
	}
	if b, err := os.ReadFile(file); err != nil || string(b) != mine { //nolint:gosec // a path of the test
		t.Errorf("the settings were changed: %q, %v", b, err)
	}
	for _, dir := range []string{state, logs} {
		if _, err := os.Lstat(filepath.Join(dir, statedir.KeptFile)); err != nil {
			t.Error(err)
		}
	}
	i.checkHardening()

	// It runs, not enrolled, and stops.
	must(t, i.Start())
	const accepts = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPreShutdown
	if q := i.waitFor(svc.Running, 30*time.Second); q.Accepts != accepts {
		t.Errorf("it accepts %#x, want %#x", q.Accepts, accepts)
	}
	i.healthy()
	if out, err := i.command("service", "prepare"); err != nil || !strings.Contains(out, "It is running. To use what was changed") {
		t.Errorf("prepare while it runs: %v: %s", err, out)
	}
	if out, err := i.command("run"); err == nil || !strings.HasPrefix(out, "meiscope-collector run: the installed collector runs as the Windows service") {
		t.Errorf("run beside the service: %v: %s", err, out)
	}
	i.wantEvents(winservice.Started, winservice.NotEnrolled)
	if took, q := i.stopNow(); took > winservice.StopLimit || q.Win32ExitCode != 0 {
		t.Errorf("stopped after %v with %d", took, q.Win32ExitCode)
	}
	i.wantEvents(winservice.Stopped)
	for _, want := range []string{`"msg":"collector started"`, `"msg":"this collector is not enrolled`, `"msg":"collector stopping"`, `"msg":"the collector stopped"`} {
		if !strings.Contains(i.log(), want) {
			t.Errorf("the log has no %s:\n%s", want, i.log())
		}
	}
	root, err := winsec.OpenRoot(logs, winsec.ServiceWrites)
	must(t, err)
	for _, name := range []string{logFile, crashLogFile} {
		f, err := winsec.Open(root, name, winsec.ServiceWrites)
		must(t, err)
		_ = f.Close()
	}
	_ = root.Close()

	i.refusals(state, logs, file)
	i.badLogs(logs)
	i.restarts()
}

func (i *installedService) healthy() {
	i.t.Helper()
	// Go's own client calls nothing in the installed program, once a command ran here.
	client := &http.Client{Transport: &http.Transport{}, Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	var last error
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		r, err := client.Get("http://" + platform.DefaultHealthAddr + "/healthz") //nolint:noctx // of this machine
		if err == nil {
			_, _ = io.Copy(io.Discard, r.Body)
			_ = r.Body.Close()
			if r.StatusCode == http.StatusOK {
				return
			}
			err = errors.New(r.Status)
		}
		last = err
	}
	i.t.Fatalf("/healthz: %v\n%s", last, i.log())
}

func (i *installedService) checkHardening() {
	i.t.Helper()
	c, err := i.Config()
	must(i.t, err)
	if c.SidType != windows.SERVICE_SID_TYPE_RESTRICTED {
		i.t.Errorf("SID type %d", c.SidType)
	}
	actions, err := i.RecoveryActions()
	must(i.t, err)
	want := []mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 5 * time.Second}, {Type: mgr.ServiceRestart, Delay: 30 * time.Second}, {Type: mgr.ServiceRestart, Delay: 5 * time.Minute}}
	if !slices.Equal(actions, want) {
		i.t.Errorf("restart %v", actions)
	}
	if after, err := i.ResetPeriod(); err != nil || after != 24*60*60 { // else it would never be every 5 minutes
		i.t.Errorf("the restarts are counted for %d s, %v", after, err)
	}
	if also, err := i.RecoveryActionsOnNonCrashFailures(); err != nil || !also {
		i.t.Errorf("restart after an error: %v, %v", also, err)
	}
	var wait, n uint32
	must(i.t, windows.QueryServiceConfig2(i.Handle, windows.SERVICE_CONFIG_PRESHUTDOWN_INFO, (*byte)(unsafe.Pointer(&wait)), 4, &n)) //nolint:gosec // the call needs the address
	if wait != 30000 {
		i.t.Errorf("%d ms for the shutdown", wait)
	}
}

// refusals: each protection is taken away once, and the service must see it.
func (i *installedService) refusals(state, logs, file string) {
	t := i.t
	t.Helper()
	must(t, i.SetRecoveryActionsOnNonCrashFailures(false)) // else it starts again meanwhile
	put := func(name, content string) func() {
		return func() {
			must(t, os.Remove(file))
			winsectest.File(t, file, "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;"+name+";;;"+winsec.ServiceSID+")", content)
		}
	}
	good := put("0x1200a9", "")
	var undo func()
	for _, c := range []struct {
		name     string
		do, back func()
		want     winservice.Event
		logged   string
	}{
		{"the system", func() { i.account("LocalSystem") }, func() { i.account(winservice.Account) }, winservice.WrongAccount, ""},
		{"a second privilege", func() { i.privileges(winservice.Privilege, "SeImpersonatePrivilege") }, func() { i.privileges(winservice.Privilege) }, winservice.Privileges, ""},
		{"a second privilege that is switched off", func() { i.privileges(winservice.Privilege, "SeIncreaseWorkingSetPrivilege") }, func() { i.privileges(winservice.Privilege) }, winservice.Privileges, ""},
		{"not restricted", func() { i.sidType(windows.SERVICE_SID_TYPE_UNRESTRICTED) }, func() { i.sidType(windows.SERVICE_SID_TYPE_RESTRICTED) }, winservice.NotRestricted, ""},
		{"the folder is open", func() { undo = loosen(t, i.outer) }, func() { undo() }, winservice.BadFolder, ""},
		{"the state is open", func() { undo = loosen(t, state) }, func() { undo() }, winservice.BadStateFolder, ""},
		{"the logs are open", func() { undo = loosen(t, logs) }, func() { undo() }, winservice.BadLogFolder, ""},
		{"a bad setting", put("0x1200a9", "# one\r\nMEISCOPE_NONE=synthetic\r\n"), good, winservice.BadSettings, "line 2"},
		{"a level that does not exist", put("0x1200a9", "MEISCOPE_LOG_LEVEL=synthetic\r\n"), good, winservice.BadSettings, "MEISCOPE_LOG_LEVEL"},
		{"an address without a port", put("0x1200a9", "MEISCOPE_HEALTH_ADDR=synthetic.example\r\n"), good, winservice.BadSettings, "MEISCOPE_HEALTH_ADDR"},
		{"a port that does not exist", put("0x1200a9", "MEISCOPE_HEALTH_ADDR=127.0.0.1:99999\r\n"), good, winservice.BadSettings, "MEISCOPE_HEALTH_ADDR"},
		{"a bad value where no name may be shown", put("0x1200a9", "MEISCOPE_PRIVACY_MODE=metadata_only\r\nMEISCOPE_SCOPE_REFRESH=synthetic\r\n"), good, winservice.BadSettings, "MEISCOPE_SCOPE_REFRESH"},
		{"settings that the service can change", put("0x1301bf", ""), good, winservice.BadSettings, "refused"},
		{"http2debug", func() { i.environment("GODEBUG=http2debug=1") }, func() { i.environment() }, winservice.HTTPDebug, "http2debug"},
		{"a crash report", func() { i.environment("GOTRACEBACK=wer") }, func() { i.environment() }, winservice.CrashReport, "GOTRACEBACK"},
		{"development credentials", func() { i.environment("MEISCOPE_DEV_CREDENTIAL_X=synthetic") }, func() { i.environment() }, winservice.DevCredentials, "DEV_CREDENTIAL"},
	} {
		before := len(i.log())
		c.do()
		if c.want == winservice.BadSettings { // its event sends the administrator there
			if out, err := i.command("service", "prepare"); err == nil || !strings.Contains(out, "will not start with these settings") || !strings.Contains(out, c.logged) {
				t.Errorf("%s: prepare says %v: %s", c.name, err, out)
			}
			must(t, i.SetRecoveryActionsOnNonCrashFailures(false)) // prepare switched it on
		}
		i.refused(c.name, c.want)
		if added := i.log()[before:]; c.logged == "" && added != "" || !strings.Contains(added, c.logged) || strings.Contains(added, "synthetic") {
			t.Errorf("%s: the log has %q", c.name, added)
		}
		c.back()
	}
	l, err := net.Listen("tcp", platform.DefaultHealthAddr)
	must(t, err)
	i.refused("the port is taken", winservice.PortTaken)
	must(t, l.Close())
	put("0x1200a9", "MEISCOPE_HEALTH_ADDR=192.0.2.1:8090\r\n")()
	i.refused("an address of another machine", winservice.NoAddress)
	good()

	// A variable of the machine is not used, and somebody is told.
	i.environment("MEISCOPE_HEALTH_ADDR=127.0.0.1:1", "MEISCOPE_STATE_DIR=C:\\synthetic")
	must(t, i.Start())
	i.healthy()
	i.stopNow()
	i.environment()
	i.wantEvents(winservice.Started, winservice.NotEnrolled, winservice.Stopped)
	if l := i.log(); !strings.Contains(l, "not used: MEISCOPE_HEALTH_ADDR") || strings.Contains(l, "synthetic") {
		t.Errorf("no warning about the variables, or their values:\n%s", l)
	}
}

// badLogs: files the service cannot write its log to, and files others may
// read or change. The log is then perhaps empty, so prepare has to say which
// of the two it is.
func (i *installedService) badLogs(logs string) {
	t := i.t
	t.Helper()
	const adminOnly = "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)"
	const cannotWrite = "When the service cannot write to it, it does not start"
	for _, name := range []string{logFile, crashLogFile} {
		path := filepath.Join(logs, name)
		for what, c := range map[string]struct {
			make func() func()
			want string
			runs bool // the service itself can work with it
		}{
			"a folder": {
				make: func() func() {
					must(t, os.Mkdir(path, 0o700))
					return func() { must(t, os.Remove(path)) }
				},
				want: cannotWrite,
			},
			"only for administrators": {
				make: func() func() {
					winsectest.File(t, path, adminOnly, "")
					return func() { must(t, os.Remove(path)) }
				},
				want: cannotWrite,
			},
			"held by another program": {
				make: func() func() {
					must(t, os.WriteFile(path, nil, 0o600))
					release, err := winsectest.Hold(path, windows.FILE_SHARE_READ)
					must(t, err)
					return func() { release(); must(t, os.Remove(path)) }
				},
				want: cannotWrite,
			},
			"open to others": {
				make: func() func() {
					winsectest.File(t, path, winsectest.Loose, "")
					return func() { must(t, os.Remove(path)) }
				},
				want: "others may read or change it",
				runs: true,
			},
		} {
			must(t, os.Rename(path, path+".kept"))
			undo := c.make()
			what = name + ", " + what
			if out, err := i.command("service", "prepare"); err == nil || !strings.Contains(out, path) || !strings.Contains(out, "is not as the service needs it") || !strings.Contains(out, c.want) {
				t.Errorf("%s: prepare says %v: %s", what, err, out)
			}
			must(t, i.SetRecoveryActionsOnNonCrashFailures(false))
			if c.runs { // the installer refuses it, the service writes its log
				must(t, i.Start())
				i.waitFor(svc.Running, 30*time.Second)
				i.healthy()
				i.stopNow()
				i.wantEvents(winservice.Started, winservice.NotEnrolled, winservice.Stopped)
			} else {
				i.refused(what, winservice.BadLogFolder)
			}
			undo()
			must(t, os.Rename(path+".kept", path))
		}
	}
	i.prepare()
	must(t, i.SetRecoveryActionsOnNonCrashFailures(false))

	// A log that cannot be put aside when it is full: the service goes on, and an
	// event says so.
	next := filepath.Join(logs, "collector.next.log")
	winsectest.File(t, next, adminOnly, "")
	must(t, i.Start())
	i.healthy()
	i.stopNow()
	i.wantEvents(winservice.Started, winservice.NotEnrolled, winservice.LogFailed, winservice.Stopped)
	must(t, os.Remove(next))
}

func (i *installedService) restarts() {
	t := i.t
	t.Helper()
	i.prepare() // the restart again

	// Killed: Windows starts it again.
	must(t, i.Start())
	q := i.waitFor(svc.Running, 30*time.Second)
	i.healthy()
	i.wantEvents(winservice.Started, winservice.NotEnrolled)
	if out, err := exec.CommandContext(t.Context(), "taskkill", "/F", "/PID", strconv.Itoa(int(q.ProcessId))).CombinedOutput(); err != nil { //nolint:gosec // a number
		t.Fatalf("%v: %s", err, out)
	}
	i.again(q.ProcessId)
	i.wantEvents(winservice.Started, winservice.NotEnrolled)
	i.stopNow()

	// A crash leaves its text.
	i.environment(testCrash + "=1")
	must(t, i.Start())
	q = i.waitFor(svc.Running, 30*time.Second)
	i.environment()
	i.again(q.ProcessId)
	i.stopNow()
	b, err := os.ReadFile(filepath.Join(i.outer, logDir, crashLogFile))
	if err != nil || !strings.Contains(string(b), "panic: synthetic crash") || !strings.Contains(string(b), "goroutine ") {
		t.Errorf("the crash log has %q, %v", b, err)
	}
	i.newEvents()

	// It does not stop in time: it is ended, and stays so.
	i.environment(testHang + "=1")
	must(t, i.Start())
	i.waitFor(svc.Running, 30*time.Second)
	took, q := i.stopNow()
	i.environment()
	if took < winservice.StopLimit-time.Second || took > winservice.StopLimit+5*time.Second || q.Win32ExitCode != 0 {
		t.Errorf("it ended after %v with %d", took, q.Win32ExitCode)
	}
	i.wantEvents(winservice.Started, winservice.StoppedLate)
	if !strings.Contains(i.log(), "did not stop in time") {
		t.Error("the log does not say so")
	}
	time.Sleep(8 * time.Second)
	if q, err := i.Query(); err != nil || q.State != svc.Stopped {
		t.Errorf("Windows started it again: %+v, %v", q, err)
	}
}

// again waits until Windows has started the service again with another process.
func (i *installedService) again(old uint32) {
	i.t.Helper()
	ctx, cancel := context.WithTimeout(i.t.Context(), 90*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		if q, err := i.Query(); err == nil && q.State == svc.Running && q.ProcessId != old {
			i.healthy()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	i.t.Fatal("Windows did not start it again")
}
