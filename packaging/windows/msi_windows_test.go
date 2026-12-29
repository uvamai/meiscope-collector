//go:build msi

// Package windows tests the finished MSI: it reads the MSI back through the
// Windows Installer interface, compares it with a fixed list, and installs,
// repairs, updates and removes it. The tests change this machine, so they are
// built only with the tag msi, and they need an administrator and a machine
// without a collector. packaging/windows/build.sh makes the three MSIs that they
// use; they look for them in dist, or where MEISCOPE_MSI_DIR says.
package windows

import (
	"debug/buildinfo"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

var update = flag.Bool("update", false, "write testdata/msi.txt anew from the MSI")

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// msis are the paths of the MSI under test, of one with a higher version and of a
// still higher one whose program always fails.
func msis(t *testing.T) (msi, next, broken string) {
	t.Helper()
	dir := os.Getenv("MEISCOPE_MSI_DIR")
	if dir == "" {
		dir = filepath.Join("..", "..", "dist")
	}
	dir, err := filepath.Abs(dir)
	must(t, err)
	found, err := filepath.Glob(filepath.Join(dir, "meiscope-collector_*_windows_amd64.msi"))
	if err != nil || len(found) != 1 {
		t.Fatalf("want one MSI in %s, got %v (%v): run packaging/windows/build.sh, or set MEISCOPE_MSI_DIR", dir, found, err)
	}
	return found[0], filepath.Join(dir, "msi-test", "next.msi"), filepath.Join(dir, "msi-test", "broken.msi")
}

var (
	msiDLL                = windows.NewLazySystemDLL("msi.dll")
	msiOpenDatabase       = msiDLL.NewProc("MsiOpenDatabaseW")
	msiOpenView           = msiDLL.NewProc("MsiDatabaseOpenViewW")
	msiViewExecute        = msiDLL.NewProc("MsiViewExecute")
	msiViewFetch          = msiDLL.NewProc("MsiViewFetch")
	msiRecordString       = msiDLL.NewProc("MsiRecordGetStringW")
	msiCloseHandle        = msiDLL.NewProc("MsiCloseHandle")
	msiOpenPackageEx      = msiDLL.NewProc("MsiOpenPackageExW")
	msiSetProperty        = msiDLL.NewProc("MsiSetPropertyW")
	msiEvaluateCondition  = msiDLL.NewProc("MsiEvaluateConditionW")
	msiSetInternalUI      = msiDLL.NewProc("MsiSetInternalUI")
	msiSummaryInformation = msiDLL.NewProc("MsiGetSummaryInformationW")
	msiSummaryProperty    = msiDLL.NewProc("MsiSummaryInfoGetPropertyW")
)

// handle is an MSIHANDLE.
type handle uint32

// call calls p, whose result is an error number.
func call(t *testing.T, what string, p *windows.LazyProc, args ...uintptr) {
	t.Helper()
	if r, _, _ := p.Call(args...); r != 0 {
		t.Fatalf("%s: %v", what, windows.Errno(r))
	}
}

func text(t *testing.T, s string) uintptr {
	t.Helper()
	p, err := windows.UTF16PtrFromString(s)
	must(t, err)
	keep = append(keep, p)
	return uintptr(unsafe.Pointer(p)) //nolint:gosec // the call needs the address
}

// keep holds the texts that calls got as numbers.
var keep []*uint16

func address(h *handle) uintptr { return uintptr(unsafe.Pointer(h)) } //nolint:gosec // the call needs the address

func openDatabase(t *testing.T, path string) handle {
	t.Helper()
	db := new(handle)
	call(t, "open "+path, msiOpenDatabase, text(t, path), 0, address(db))
	runtime.KeepAlive(db)
	t.Cleanup(func() { _, _, _ = msiCloseHandle.Call(uintptr(*db)) })
	return *db
}

// rows returns the rows of a query, each with its first columns as text.
func rows(t *testing.T, db handle, query string, columns int) [][]string {
	t.Helper()
	view := new(handle)
	call(t, query, msiOpenView, uintptr(db), text(t, query), address(view))
	defer func() { _, _, _ = msiCloseHandle.Call(uintptr(*view)) }()
	call(t, query, msiViewExecute, uintptr(*view), 0)
	var out [][]string
	for {
		record := new(handle)
		r, _, _ := msiViewFetch.Call(uintptr(*view), address(record))
		if windows.Errno(r) == windows.ERROR_NO_MORE_ITEMS { //nolint:errorlint // a number
			return out
		}
		if r != 0 {
			t.Fatalf("%s: %v", query, windows.Errno(r))
		}
		row := make([]string, columns)
		for i := range row {
			buf := make([]uint16, 4096)
			n := uint32(len(buf))                                                                                                          //nolint:gosec // small
			call(t, query, msiRecordString, uintptr(*record), uintptr(i+1), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n))) //nolint:gosec // the call needs the addresses
			row[i] = windows.UTF16ToString(buf[:n])
		}
		_, _, _ = msiCloseHandle.Call(uintptr(*record))
		out = append(out, row)
	}
}

// content is everything in the MSI that decides what it does, as text: each table with
// its rows. What is another one in each build is left out.
func content(t *testing.T, path string) string {
	t.Helper()
	db := openDatabase(t, path)
	var b strings.Builder
	var tables []string
	for _, r := range rows(t, db, "SELECT `Name` FROM `_Tables`", 1) {
		tables = append(tables, r[0])
	}
	slices.Sort(tables)
	for _, table := range tables {
		switch table {
		case "MsiFileHash", "_Validation": // of the content of the files; of the format
			b.WriteString("[" + table + "] not compared\n\n")
			continue
		}
		var columns, shown []string
		for _, c := range rows(t, db, "SELECT `Name` FROM `_Columns` WHERE `Table` = '"+table+"' ORDER BY `Number`", 1) {
			columns = append(columns, c[0])
		}
		for _, c := range columns {
			// The data of a stream; sizes, numbers and versions of this build.
			if c == "Data" || table == "File" && (c == "FileSize" || c == "Version" || c == "Language") || table == "Upgrade" && strings.HasPrefix(c, "Version") {
				continue
			}
			shown = append(shown, c)
		}
		var lines []string
		for _, r := range rows(t, db, "SELECT `"+strings.Join(shown, "`, `")+"` FROM `"+table+"`", len(shown)) {
			if table == "Property" && (r[0] == "ProductCode" || r[0] == "ProductVersion") {
				r[1] = "(of this build)"
			}
			lines = append(lines, strings.Join(r, " | "))
		}
		slices.Sort(lines)
		b.WriteString("[" + table + "] " + strings.Join(shown, " | ") + "\n" + strings.Join(lines, "\n") + "\n\n")
	}
	b.WriteString("[platform and language] " + template(t, db) + "\n")
	return b.String()
}

// template says for which processor the MSI is: with Intel, the program would go to
// the folder for 32-bit programs.
func template(t *testing.T, db handle) string {
	t.Helper()
	info := new(handle)
	call(t, "summary", msiSummaryInformation, uintptr(db), 0, 0, address(info))
	defer func() { _, _, _ = msiCloseHandle.Call(uintptr(*info)) }()
	buf := make([]uint16, 256)
	var kind, number, n uint32
	n = uint32(len(buf)) //nolint:gosec // small
	var when windows.Filetime
	call(t, "template", msiSummaryProperty, uintptr(*info), 7, uintptr(unsafe.Pointer(&kind)), uintptr(unsafe.Pointer(&number)), //nolint:gosec // the call needs the addresses
		uintptr(unsafe.Pointer(&when)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n))) //nolint:gosec // as above
	return windows.UTF16ToString(buf[:n])
}

// TestMSIContent: the MSI holds exactly what testdata/msi.txt says: files, binary
// table, actions with their kind, account, command and order, service, registry,
// conditions and texts. Anything more, less or different is red. That also shows
// that nothing of WiX itself is in it.
func TestMSIContent(t *testing.T) {
	msi, _, _ := msis(t)
	const file = "testdata/msi.txt"
	got := content(t, msi)
	if *update {
		must(t, os.WriteFile(file, []byte(got), 0o600))
	}
	b, err := os.ReadFile(file)
	must(t, err)
	want := strings.ReplaceAll(string(b), "\r\n", "\n")
	if got == want {
		return
	}
	g, w := strings.Split(got, "\n"), strings.Split(want, "\n")
	for _, l := range g {
		if !slices.Contains(w, l) {
			t.Errorf("only in the MSI: %s", l)
		}
	}
	for _, l := range w {
		if !slices.Contains(g, l) {
			t.Errorf("not in the MSI: %s", l)
		}
	}
	t.Error("the MSI is not what " + file + " says")
}

// TestMSIConditions asks Windows Installer itself how it judges the conditions of the
// MSI on other machines and for other commands.
func TestMSIConditions(t *testing.T) {
	msi, _, _ := msis(t)
	conditions := rows(t, openDatabase(t, msi), "SELECT `Condition`, `Description` FROM `LaunchCondition`", 2)
	_, _, _ = msiSetInternalUI.Call(2, 0) // no windows
	// refusal is the text with which it stops, or nothing.
	refusal := func(properties ...string) string {
		t.Helper()
		const ignoreMachineState = 1
		session := new(handle)
		call(t, "open the package", msiOpenPackageEx, text(t, msi), ignoreMachineState, address(session))
		defer func() { _, _, _ = msiCloseHandle.Call(uintptr(*session)) }()
		for _, p := range append([]string{"WINDOWSBUILDNUMBER=26100"}, properties...) {
			name, value, _ := strings.Cut(p, "=")
			call(t, p, msiSetProperty, uintptr(*session), text(t, name), text(t, value))
		}
		var stops []string
		for _, c := range conditions {
			switch r, _, _ := msiEvaluateCondition.Call(uintptr(*session), text(t, c[0])); r {
			case 0:
				stops = append(stops, c[1])
			case 1:
			default:
				t.Fatalf("%s: result %d", c[0], r)
			}
		}
		return strings.Join(stops, "\n")
	}
	const old, folder, rollback = "This version of Windows cannot run the collector. Install it on a newer server", "installs only into C:\\Program Files\\Meiscope Collector\\", "Nothing was changed. Rollback of Windows Installer is switched off"
	for _, c := range []struct {
		properties []string
		want       string
	}{
		{[]string{"WINDOWSBUILDNUMBER=26100"}, ""}, // Server 2025
		{[]string{"WINDOWSBUILDNUMBER=20348"}, ""}, // Server 2022
		{[]string{"WINDOWSBUILDNUMBER=20347"}, old},
		{[]string{"WINDOWSBUILDNUMBER=17763"}, old}, // Server 2019
		{[]string{"WINDOWSBUILDNUMBER=14393"}, old}, // Server 2016
		{[]string{"WINDOWSBUILDNUMBER=9600"}, old},  // Server 2012 R2
		{[]string{"WINDOWSBUILDNUMBER="}, old},      // it could not be read
		{[]string{`INSTALLFOLDER=C:\Somewhere`}, folder},
		// What is installed can always be repaired and removed.
		{[]string{"Installed=1", "WINDOWSBUILDNUMBER=17763", `INSTALLFOLDER=C:\Somewhere`}, ""},
		{[]string{"Installed=1", "REMOVE=ALL"}, ""},
		{[]string{"Installed=1", "REMOVE=ALL", "DELETESTATE=1"}, ""},
		{[]string{"Installed=1", "REMOVE=ALL", "DISABLEROLLBACK=1"}, ""},
		{[]string{"Installed=1", "REMOVE=ALL", "DELETESTATE=1", "DISABLEROLLBACK=1"}, rollback},
		{[]string{"Installed=1", "REMOVE=ALL", "DELETESTATE=1", "ROLLBACKPOLICY=#1"}, rollback},
		{[]string{"Installed=1", "REMOVE=ALL", "DELETESTATE=1", "ROLLBACKPOLICY=#0"}, ""},
		{[]string{"Installed=1", "REMOVE=ALL", "DELETESTATE=1", "ROLLBACKUSERPOLICY=#1"}, rollback},
		{[]string{"Installed=1", "REINSTALL=ALL", "DELETESTATE=1", "DISABLEROLLBACK=1"}, ""},                          // a repair deletes nothing
		{[]string{"Installed=1", "REMOVE=ALL", "UPGRADINGPRODUCTCODE={X}", "DELETESTATE=1", "DISABLEROLLBACK=1"}, ""}, // nor does an update
	} {
		if got := refusal(c.properties...); got == "" != (c.want == "") || !strings.Contains(got, c.want) || strings.Contains(got, "\n") {
			t.Errorf("%q: %q, want %q", c.properties, got, c.want)
		}
	}
}

// builtWithTag says whether the program was built with the tag.
func builtWithTag(t *testing.T, program, tag string) bool {
	t.Helper()
	info, err := buildinfo.ReadFile(program)
	must(t, err)
	for _, s := range info.Settings {
		if s.Key == "-tags" {
			return slices.Contains(strings.Split(s.Value, ","), tag)
		}
	}
	return false
}

// TestMSIExeCarriesTheMSITag: the program in the MSI was built with the tag msi. Only
// then it is the one for the fixed folders and the service. The check itself says no
// for a program without the tag.
func TestMSIExeCarriesTheMSITag(t *testing.T) {
	msi, _, broken := msis(t)
	unpacked := func(path string) string {
		t.Helper()
		dir := t.TempDir()
		if code, log := msiexec(t, "/a", path, "TARGETDIR="+dir); code != 0 {
			t.Fatalf("code %d\n%s", code, log)
		}
		return filepath.Join(dir, "PFiles64", "Meiscope Collector", "meiscope-collector.exe")
	}
	if !builtWithTag(t, unpacked(msi), "msi") {
		t.Error("the program was not built with the tag msi")
	}
	if builtWithTag(t, unpacked(broken), "msi") {
		t.Error("a program without the tag passes the check")
	}
}

func gone(path string) bool {
	_, err := os.Lstat(path)
	return errors.Is(err, os.ErrNotExist)
}
