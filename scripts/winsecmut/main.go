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
	{"any form of path", false, "if len(volume) != 2 ||", "if false && len(volume) != 2 && false ||"},
	{"any drive", false, "if windows.GetDriveType(p) != windows.DRIVE_FIXED {", "if false && windows.GetDriveType(p) != windows.DRIVE_FIXED {"},
	{"MakeDir takes a similar directory", false, "	if err == nil {\n		err = o.exact(r, service)", "	if err == nil {\n		err = o.judge(r, service)"},
	{"the service may call MakeDir", false, "if err == nil && !admin {", "if false && !admin {"},
	{"Create opens what exists", false, "windows.FILE_CREATE, sd)", "windows.FILE_OPEN_IF, sd)"},
	{"Create leaves the rights to Windows", false, "if sd, err = descriptor(r, false)", "if _, err = descriptor(r, false)"},
	{"Create does not look at the file of an administrator", true, "		err = o.exact(r, service)\n	default:", "	default:"},
	{"Create does not look at the file of the service", false, "err = o.ownFile(service)", "_ = o.ownFile(service)"},
	{"Create accepts a similar file of the service", false, "err = o.ownFile(service)", "err = o.judge(r, service)"},
	{"a refused file stays", false, "remove(f), f.Close()", "f.Close()"},
	{"Open does not check", false, "	if err := Check(f, r); err != nil {\n		_ = f.Close()\n		return nil, err\n	}\n	return f, nil", "	return f, nil"},
	{"a path that is not full", false, "!filepath.IsAbs(path) || ", ""},
	{"a path with ..", false, "filepath.Clean(path) != path || ", ""},
	{"a path with a stream", false, " || strings.Contains(path[2:], \":\")", ""},
	{"the user's file is not judged", false, "err = o.judgeUser(who, service, othersRead)", "_ = o.judgeUser(who, service, othersRead)"},
	{"others may read a secret", false, "windows.DELETE, false)\n}", "windows.DELETE, true)\n}"},
	{"others may not read what is trusted", false, "windows.FILE_GENERIC_READ, true)", "windows.FILE_GENERIC_READ, false)"},
	{"Erase does not overwrite", false, "f.WriteAt(make([]byte, st.Size()), 0)", "f.WriteAt(make([]byte, st.Size()*0), 0)"},
	{"Erase does not remove", false, "errors.Join(f.Sync(), remove(f))", "f.Sync()"},
	{"Erase removes by name", false, "errors.Join(f.Sync(), remove(f))", "errors.Join(f.Sync(), os.Remove(f.Name()))"},
	// Two checks for the same thing: each alone may go.
	{"links are followed, but not in the way", true, "windows.FILE_OPEN_REPARSE_POINT|kind", "kind"},
	{"OBJ_DONT_REPARSE is missing", true, "windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE", "windows.OBJ_CASE_INSENSITIVE"},
	{"links above are not looked at", true, "(o.reparse || !o.dir)", "!o.dir"},
	{"links are followed", false, both[0], both[1]},
	{"each directory is opened by its path", false, byPath[0], byPath[1]},
	{"the directories above are opened to list them", false, "openAt(dir, part, windows.FILE_READ_ATTRIBUTES,", "openAt(dir, part, windows.FILE_READ_ATTRIBUTES|windows.FILE_LIST_DIRECTORY,"},
	{"the root is not compared", false, "if !os.SameFile(checked, opened) {", "if false && !os.SameFile(checked, opened) {"},
	{"MakeDir leaves the rights to Windows", false, "windows.FILE_CREATE, windows.FILE_DIRECTORY_FILE, sd)", "windows.FILE_CREATE, windows.FILE_DIRECTORY_FILE, map[bool]*windows.SECURITY_DESCRIPTOR{true: sd}[false])"},
	{"OpenRoot does not check", false, "	if err := Check(f, r); err != nil {\n		return nil, err\n	}\n	root, err", "	root, err"},
	{"a name with a separator or stream", false, "strings.ContainsAny(name, `\\/:`) || ", ""},
	{"a name that ends in a dot or space", false, "strings.TrimRight(name, \". \") != name || ", ""},
	{"a name with a control character", false, " || strings.ContainsFunc(name, unicode.IsControl)", " || false && strings.ContainsFunc(name, unicode.IsControl)"},
	{"any name", false, "if !filepath.IsLocal(name) || ", "if "},
}

const attributes = "windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,\n			SecurityDescriptor: sd,\n		}\n		oa.Length = uint32(unsafe.Sizeof(oa))\n		var done windows.IO_STATUS_BLOCK\n		return windows.NtCreateFile(&h, access|windows.SYNCHRONIZE, &oa, &done, nil, windows.FILE_ATTRIBUTE_NORMAL,\n			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, disposition,\n			windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_REPARSE_POINT|kind"

var both = [2]string{attributes, strings.NewReplacer(" | windows.OBJ_DONT_REPARSE", "", "|windows.FILE_OPEN_REPARSE_POINT", "").Replace(attributes)}

const byHandle = "windows.NewNTUnicodeString(name)\n	if err != nil {\n		return nil, err\n	}\n	var h windows.Handle\n	err = control(dir, func(parent windows.Handle) error {\n		oa := windows.OBJECT_ATTRIBUTES{\n			RootDirectory:      parent,\n			ObjectName:         ntName,\n			Attributes:         windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,"

var byPath = [2]string{byHandle, strings.NewReplacer("(name)", "(`\\??\\` + full)", "RootDirectory:      parent,\n", "", " | windows.OBJ_DONT_REPARSE", "").Replace(byHandle)}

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
