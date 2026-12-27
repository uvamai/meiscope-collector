// Winsecmut changes internal/winsec/winsec_windows.go in one place at a time
// and expects a test to fail each time. It runs on Windows, as an
// administrator: winsecmut SHARD OF.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

const file = "internal/winsec/winsec_windows.go"

// green mutations are expected to pass: a second check behind them holds.
var mutations = []struct {
	name     string
	green    bool
	from, to string
}{
	{"Check does not judge", false, "err = o.judge(r, service)", "_ = o.judge(r, service)"},
	{"links are not seen", false, "info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0", "false"},
	{"second names are not seen", false, "o.links = info.NumberOfLinks", "o.links = 1"},
	{"no list is taken for an empty one", false, "err == nil && list == nil {\n", "err == nil && list == nil {\n		o.hasList = true\n"},
	{"inheritance is not seen", false, "o.protected = flags&windows.SE_DACL_PROTECTED != 0", "o.protected = flags != 0"},
	{"devices are not told apart", false, "if kind != windows.FILE_TYPE_DISK {", "if false && kind != 0 {"},
	{"owner is left to Windows", false, "sddl(administratorsSID, wanted(r, dir, service))", "strings.TrimPrefix(sddl(administratorsSID, wanted(r, dir, service)), \"O:\"+administratorsSID)"},
	{"the service makes files that it may only read", false, "if r == ServiceWrites && u == service", "if u == service"},
	{"everybody is an administrator", false, "err != nil || is {\n		return is, err", "err != nil || is || true {\n		return true, err"},
	{"openDir follows a link", false, "windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT", "windows.FILE_FLAG_BACKUP_SEMANTICS"},
	{"links above are accepted", false, "(o.reparse || !o.dir)", "!o.dir"},
	{"any form of path", false, "if len(volume) != 2 ||", "if false && len(volume) != 2 && false ||"},
	{"any drive", false, "if windows.GetDriveType(drive) != windows.DRIVE_FIXED {", "if false && windows.GetDriveType(drive) != windows.DRIVE_FIXED {"},
	{"MakeDir takes a similar directory", false, "	if err == nil {\n		err = o.exact(r, service)", "	if err == nil {\n		err = o.judge(r, service)"},
	{"the service may call MakeDir", false, "if err == nil && !admin {", "if false && !admin {"},
	{"MakeDir leaves the rights to Windows", false, "windows.CreateDirectory(p, &sa)", "windows.CreateDirectory(p, nil)"},
	{"OpenRoot does not check", false, "	if err := Check(f, r); err != nil {\n		return nil, err\n	}\n	root, err", "	root, err"},
	{"the held directory can be moved", true, "windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING", "windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING"},
	{"the two handles are not compared", true, "if !os.SameFile(checked, opened) {", "if false && !os.SameFile(checked, opened) {"},
	{"Create opens what exists", false, "windows.FILE_CREATE, sd)", "windows.FILE_OPEN_IF, sd)"},
	{"Create leaves the rights to Windows", false, "if sd, err = descriptor(r, false)", "if _, err = descriptor(r, false)"},
	{"Create does not look at the file of an administrator", true, "		err = o.exact(r, service)\n	default:", "	default:"},
	{"Create does not look at the file of the service", false, "err = o.ownFile(service)", "_ = o.ownFile(service)"},
	{"Create accepts a similar file of the service", false, "err = o.ownFile(service)", "err = o.judge(r, service)"},
	{"a refused file stays", false, "remove(f), f.Close()", "f.Close()"},
	{"Open does not check", false, "	if err := Check(f, r); err != nil {\n		_ = f.Close()\n		return nil, err\n	}\n	return f, nil", "	return f, nil"},
	{"Open follows a link", false, "windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT", "windows.FILE_NON_DIRECTORY_FILE"},
	{"a path that is not full", false, "!filepath.IsAbs(path) || ", ""},
	{"a path with ..", false, "filepath.Clean(path) != path || ", ""},
	{"a path with a stream", false, " || strings.Contains(path[2:], \":\")", ""},
	{"a name with a separator or stream", false, "strings.ContainsAny(name, `\\/:`) || ", ""},
	{"the user's file is not judged", false, "err = o.judgeUser(who, service, othersRead)", "_ = o.judgeUser(who, service, othersRead)"},
	{"others may read a secret", false, "windows.DELETE, false)\n}", "windows.DELETE, true)\n}"},
	{"others may not read what is trusted", false, "windows.FILE_GENERIC_READ, true)", "windows.FILE_GENERIC_READ, false)"},
	{"Erase does not overwrite", false, "f.WriteAt(make([]byte, st.Size()), 0)", "f.WriteAt(make([]byte, st.Size()*0), 0)"},
	{"Erase does not remove", false, "errors.Join(f.Sync(), remove(f))", "f.Sync()"},
	{"Erase removes by name", false, "errors.Join(f.Sync(), remove(f))", "errors.Join(f.Sync(), os.Remove(f.Name()))"},
	{"any name", false, "if !filepath.IsLocal(name) ||", "if false && !filepath.IsLocal(name) && false ||"},
}

var failed = regexp.MustCompile(`(?m)^--- FAIL: (\S+)`)

func run() error {
	shard, err := strconv.Atoi(os.Args[1])
	if err != nil {
		return err
	}
	of, err := strconv.Atoi(os.Args[2])
	if err != nil {
		return err
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	text := strings.ReplaceAll(string(b), "\r\n", "\n")
	bad := 0
	for i, m := range mutations {
		if n := strings.Count(text, m.from); n != 1 {
			return fmt.Errorf("%s: found %d times", m.name, n)
		}
		if i%of != shard {
			continue
		}
		if err := os.WriteFile(file, []byte(strings.Replace(text, m.from, m.to, 1)), 0o600); err != nil { //nolint:gosec // the file named above
			return err
		}
		out, err := exec.Command("go", "test", "-count=1", "-timeout=6m", "-vet=off", "./internal/winsec").CombinedOutput()
		names := failed.FindAllStringSubmatch(string(out), -1)
		result := "red"
		switch {
		case err == nil:
			result = "green"
		case len(names) == 0:
			result = "no test failed: " + string(out)
		}
		if want := map[bool]string{true: "green", false: "red"}[m.green]; result != want {
			bad++
			result += "  <-- not as expected"
		}
		fmt.Printf("%2d %s: %s %v\n", i+1, m.name, result, names)
	}
	if bad > 0 {
		return fmt.Errorf("%d not as expected", bad)
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
