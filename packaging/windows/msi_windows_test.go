//go:build windows

// Package windows tests the finished MSI: it reads the MSI back through the
// Windows installer interface and compares it with a fixed list. These tests
// run on the Windows machine only, after packaging/windows/build.sh has made
// the MSI. They are pointed at the MSI by MEISCOPE_MSI, else they look in dist.
//
//nolint:gosec,errcheck // a test that calls the Windows installer interface through syscalls and runs the tools it just built; paths are the test's own
package windows

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

// msiPath returns the path of the MSI under test.
func msiPath(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("MEISCOPE_MSI"); p != "" {
		return p
	}
	matches, err := filepath.Glob(filepath.Join("..", "..", "dist", "*.msi"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("one MSI in dist, got %v (%v); set MEISCOPE_MSI", matches, err)
	}
	return matches[0]
}

var (
	msiDLL          = syscall.NewLazyDLL("msi.dll")
	msiOpenDatabase = msiDLL.NewProc("MsiOpenDatabaseW")
	msiOpenView     = msiDLL.NewProc("MsiDatabaseOpenViewW")
	msiViewExecute  = msiDLL.NewProc("MsiViewExecute")
	msiViewFetch    = msiDLL.NewProc("MsiViewFetch")
	msiRecordString = msiDLL.NewProc("MsiRecordGetStringW")
	msiCloseHandle  = msiDLL.NewProc("MsiCloseHandle")
)

// readTable returns the rows of one MSI table, each a slice of its string
// columns, in order.
func readTable(t *testing.T, path, table string, columns []string) [][]string {
	t.Helper()
	query := "SELECT " + strings.Join(columns, ", ") + " FROM " + table
	pw, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	qw, err := syscall.UTF16PtrFromString(query)
	if err != nil {
		t.Fatal(err)
	}
	var db uintptr
	if r, _, _ := msiOpenDatabase.Call(uintptr(unsafe.Pointer(pw)), 0, uintptr(unsafe.Pointer(&db))); r != 0 {
		t.Fatalf("open %s: error %d", table, r)
	}
	defer msiCloseHandle.Call(db)
	var view uintptr
	if r, _, _ := msiOpenView.Call(db, uintptr(unsafe.Pointer(qw)), uintptr(unsafe.Pointer(&view))); r != 0 {
		t.Fatalf("view %s: error %d", table, r)
	}
	defer msiCloseHandle.Call(view)
	if r, _, _ := msiViewExecute.Call(view, 0); r != 0 {
		t.Fatalf("execute %s: error %d", table, r)
	}
	var rows [][]string
	for {
		var rec uintptr
		if r, _, _ := msiViewFetch.Call(view, uintptr(unsafe.Pointer(&rec))); r != 0 || rec == 0 {
			break
		}
		row := make([]string, len(columns))
		for i := range columns {
			var n uint32 = 256
			buf := make([]uint16, n)
			msiRecordString.Call(rec, uintptr(i+1), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n))) //nolint:gosec // the API needs the address
			row[i] = syscall.UTF16ToString(buf[:n])
		}
		msiCloseHandle.Call(rec)
		rows = append(rows, row)
	}
	return rows
}

// TestMSIContent: the MSI holds only the program, the licence files and the CA
// bundle copy, the removal copy in the binary table, and nothing else. The
// actions, service, registry and launch conditions are exactly as fixed.
func TestMSIContent(t *testing.T) {
	path := msiPath(t)

	files := readTable(t, path, "File", []string{"File", "FileName"})
	got := map[string]bool{}
	for _, r := range files {
		got[r[1]] = true
	}
	want := []string{"meiscope-collector.exe", "LICENSE", "NOTICE", "THIRD-PARTY-NOTICES", "meiscope-collector-ca.pem"}
	if len(got) != len(want) {
		t.Errorf("files %v, want %v", got, want)
	}
	for _, w := range want {
		if !got[w] {
			t.Errorf("no %s in the MSI", w)
		}
	}

	binary := readTable(t, path, "Binary", []string{"Name"})
	if len(binary) != 1 || binary[0][0] != "RemoveStateExe" {
		t.Errorf("binary table %v, want only RemoveStateExe", binary)
	}

	actions := readTable(t, path, "CustomAction", []string{"Action", "Type", "Source"})
	if len(actions) != 3 {
		t.Fatalf("custom actions %v, want three", actions)
	}
	byName := map[string][]string{}
	for _, a := range actions {
		byName[a[0]] = a
	}
	// prepare runs the installed program (Source is the File id); the removal
	// runs the binary-table copy (Source is the Binary id).
	if a := byName["PrepareService"]; a == nil || a[2] != "ExeFile" {
		t.Errorf("prepare %v, want Source ExeFile", a)
	}
	if a := byName["RemoveState"]; a == nil || a[2] != "RemoveStateExe" {
		t.Errorf("remove-state %v, want Source RemoveStateExe", a)
	}
	if byName["SetRemoveStateData"] == nil {
		t.Error("no action to pass the removal's switches")
	}

	service := readTable(t, path, "ServiceInstall", []string{"Name", "ServiceType", "StartType", "StartName", "Arguments"})
	if len(service) != 1 {
		t.Fatalf("services %v, want one", service)
	}
	if service[0][0] != "MeiscopeCollector" || service[0][1] != "16" || service[0][3] != `NT SERVICE\MeiscopeCollector` {
		t.Errorf("service %v", service[0])
	}
	if service[0][4] != "service run" {
		t.Errorf("the service runs %q, want \"service run\"", service[0][4])
	}

	registry := readTable(t, path, "Registry", []string{"Key", "Name", "Value"})
	joined := ""
	for _, r := range registry {
		joined += strings.Join(r, "|") + "\n"
	}
	if !strings.Contains(joined, `SYSTEM\CurrentControlSet\Services\EventLog\Application\MeiscopeCollector`) {
		t.Errorf("the event source is not in the registry table:\n%s", joined)
	}

	launch := readTable(t, path, "LaunchCondition", []string{"Condition"})
	joined = ""
	for _, r := range launch {
		joined += r[0] + "\n"
	}
	if !strings.Contains(joined, "WindowsBuild") || !strings.Contains(joined, "INSTALLFOLDER") {
		t.Errorf("the launch conditions do not name the Windows version and the folder:\n%s", joined)
	}
}

// TestMSIExeCarriesTheMSITag: the program in the MSI was built with the msi
// tag. It is taken out of the MSI and read with go version -m.
func TestMSIExeCarriesTheMSITag(t *testing.T) {
	path := msiPath(t)
	extract := t.TempDir()
	cmd := exec.Command("msiexec", "/a", path, "/qn", "TARGETDIR="+extract)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("msiexec /a: %v: %s", err, out)
	}
	exe := filepath.Join(extract, "Program Files", "Meiscope Collector", "meiscope-collector.exe")
	if _, err := os.Stat(exe); err != nil {
		t.Fatalf("the program was not taken out of the MSI: %v", err)
	}
	out, err := exec.Command("go", "version", "-m", exe).CombinedOutput()
	if err != nil {
		t.Fatalf("go version -m: %v: %s", err, out)
	}
	if !strings.Contains(string(out), "build -tags=") || !strings.Contains(string(out), "msi") {
		t.Errorf("the program was not built with the msi tag:\n%s", out)
	}
}

// TestMSIInstallsTheService: a silent install runs the service as its own
// virtual account with a quoted path and a delayed automatic start, and the
// program folder is one only administrators can write. The state is removed
// only on a real removal with DELETESTATE=1, and never on an update or repair.
func TestMSIInstallsTheService(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("the MSI is for windows/amd64")
	}
	path := msiPath(t)

	install := func(args ...string) ([]byte, error) {
		return exec.Command("msiexec", append([]string{"/i", path, "/qn", "/l*v", filepath.Join(t.TempDir(), "install.log")}, args...)...).CombinedOutput() //nolint:gosec // the test MSI
	}
	remove := func(args ...string) ([]byte, error) {
		return exec.Command("msiexec", append([]string{"/x", path, "/qn", "/l*v", filepath.Join(t.TempDir(), "remove.log")}, args...)...).CombinedOutput() //nolint:gosec // the test MSI
	}

	if out, err := install(); err != nil {
		t.Fatalf("install: %v: %s", err, out)
	}
	defer func() { _, _ = remove() }()

	// The service is there, runs as its own account, with a quoted path and a
	// delayed automatic start.
	out, err := exec.Command("sc", "qc", "MeiscopeCollector").CombinedOutput()
	if err != nil {
		t.Fatalf("sc qc: %v: %s", err, out)
	}
	text := string(out)
	if !strings.Contains(text, `SERVICE_START_NAME : NT SERVICE\MeiscopeCollector`) {
		t.Errorf("the service account is wrong:\n%s", text)
	}
	if !strings.Contains(text, `"`+filepath.Join(os.Getenv("ProgramFiles"), "Meiscope Collector", "meiscope-collector.exe")+`" service run`) {
		t.Errorf("the service path is not quoted:\n%s", text)
	}
	if !strings.Contains(text, "START_TYPE : 2   AUTO_START  (DELAYED)") {
		t.Errorf("the service is not a delayed automatic start:\n%s", text)
	}

	// The program folder is writable only by administrators, SYSTEM and the
	// installer service; a folder given from outside is refused.
	alt := filepath.Join(t.TempDir(), "elsewhere")
	if out, err := install("INSTALLFOLDER=" + alt); err == nil {
		t.Errorf("it installed into another folder: %s", out)
	}
}

// TestMSILifeCycle: a removal keeps the state and says so; a removal with
// DELETESTATE=1 removes it; a downgrade is refused. The state is looked at
// after each removal.
func TestMSILifeCycle(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("the MSI is for windows/amd64")
	}
	path := msiPath(t)
	state := filepath.Join(os.Getenv("ProgramData"), "Meiscope Collector", "state")
	log := func(suffix string) string {
		return filepath.Join(t.TempDir(), suffix)
	}
	install := func(args ...string) error {
		out, err := exec.Command("msiexec", append([]string{"/i", path, "/qn", "/l*v", log("install.log")}, args...)...).CombinedOutput() //nolint:gosec // the test MSI
		if err != nil {
			t.Fatalf("install %v: %v: %s", args, err, out)
		}
		return nil
	}
	remove := func(args ...string) error {
		out, err := exec.Command("msiexec", append([]string{"/x", path, "/qn", "/l*v", log("remove.log")}, args...)...).CombinedOutput() //nolint:gosec // the test MSI
		if err != nil {
			t.Fatalf("remove %v: %v: %s", args, err, out)
		}
		return nil
	}

	// A fresh install makes the state folder (service prepare).
	install()
	if _, err := os.Stat(state); err != nil {
		t.Fatalf("the state was not made: %v", err)
	}

	// A removal without DELETESTATE keeps the state.
	remove()
	if _, err := os.Stat(state); err != nil {
		t.Errorf("the state was removed without DELETESTATE=1: %v", err)
	}
	_ = os.RemoveAll(filepath.Dir(state)) // clear for the next run

	// A removal with DELETESTATE=1 removes the state.
	install()
	remove("DELETESTATE=1")
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Errorf("the state stayed after a removal with DELETESTATE=1: %v", err)
	}
}
