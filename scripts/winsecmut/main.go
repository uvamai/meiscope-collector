// Winsecmut changes the code for Windows in one place at a time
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

// green mutations are expected to pass: a second check behind them holds. args
// are those of go test.
var mutations = []struct {
	name     string
	green    bool
	file     string
	args     string
	from, to string
}{
	{"Erase does not remove", false, ws, tw, "errors.Join(overwrite(f), remove(f))", "overwrite(f)"},
	{"Erase removes by name", false, ws, tw, "errors.Join(overwrite(f), remove(f))", "errors.Join(overwrite(f), os.Remove(f.Name()))"},
	{"Erase keeps what it cannot overwrite", false, ws, tw, "func Erase(f *os.File) error { return errors.Join(overwrite(f), remove(f)) }", "func Erase(f *os.File) error {\n	if err := overwrite(f); err != nil {\n		return err\n	}\n	return remove(f)\n}"},
	{"OpenRoot does not check", false, ws, tw, "	if err := check(f); err != nil {\n		return nil, err\n	}\n", ""},
	{"a link as state directory gets another reason", false, ws, "-run=TestEnrolKeepsTheCodeForAWrongDirectory ./cmd/meiscope-collector", "return openRoot(path, noLink)", "return openRoot(path, func(*os.File) error { return nil })"},
	{"any name", false, ws, tw, "return filepath.IsLocal(name) && ", "return "},
	{"a name with a separator or stream", false, ws, tw, "!strings.ContainsAny(name, `\\/:`) && ", ""},
	{"a name that ends in a dot or space", false, ws, tw, "strings.TrimRight(name, \". \") == name && ", ""},
	{"a name with a control character", false, ws, tw, " && !strings.ContainsFunc(name, unicode.IsControl)", " && (true || strings.ContainsFunc(name, unicode.IsControl))"},
	{"an old Windows gets no clear text", false, ws, tw, "fmt.Errorf(\"%s: %w\", full, errTooOld)", "err"},
	{"files in a directory of the user are not judged", false, pl, tw, "err = o.judgeOwn(p.user)", "_ = o.judgeOwn(p.user)"},
	{"the installed program takes a directory of the user", false, pl, "-tags=msi -run=TestADirectoryOfTheUser ./internal/winsec", "o.kindOf(service, u, OwnDirectories)", "o.kindOf(service, u, true)"},
	{"the stricter rule is not used", false, pl, "./internal/credential", "if setup || p.kind == setupKind {", "if p.kind == setupKind {"},
	{"RenameNew replaces", false, pl, ts, "	info.size = uint32(", "	info.replace = 1\n	info.size = uint32("},
	{"files in the state directory are not checked", false, sw, ts, "ours(d.place.Check(f, d.setup))", "nil"},
	{"the state directory is not strict", false, sw, ts, "d.place, d.strict = p, true", "d.place, d.strict = p, false"},
	{"no kept file", false, sw, ts, "if err := keep(root); err != nil {", "if err := error(nil); err != nil {"},
	{"the service can change the kept file", false, sw, ts, "d.place.Create(KeptFile, true)", "d.place.Create(KeptFile, false)"},
	{"the state directory is made without its rights", false, sw, ts, "return winsec.MakeDir(path, winsec.ServiceWrites)", "return fsutil.MkdirAll(fsutil.OS{}, path, 0o700)"},
	{"the state directory is opened through a link", false, sw, ts, "winsec.OpenDir(path)", "os.OpenRoot(path)"},
	{"directories are made in the state directory", false, sw, ts, "	if d.place.State() {\n		return d.refuse", "	if false {\n		return d.refuse"},
	{"a named file is opened through a link", false, sw, ts, "winsec.OpenTrusted(path)", "os.Open(path)"},
	{"names that Windows changes", false, sw, ts, "return winsec.PlainName(name)", "return true"},
	{"no waiting for an open file", false, iu, "./internal/fsutil ./internal/statedir", "|| time.Now().After(end)", "|| !time.Now().After(end)"},
	{"access denied is not waited for", false, iu, "./internal/fsutil ./internal/statedir", " && !errors.Is(err, windows.ERROR_ACCESS_DENIED)", ""},
	{"credentials are made as other files", false, "internal/credential/file.go", "./internal/credential", "return d.ForSetup(), filepath", "return d, filepath"},
	{"the vault setup is read as other files", false, "internal/vault/source.go", "./internal/vault", "d.ForSetup().Read(", "d.Read("},
	{"vault use installs as other files", false, "cmd/meiscope-collector/vault.go", "-run=Vault ./cmd/meiscope-collector", "vault.Apply(state.ForSetup(),", "vault.Apply(state,"},
	{"the identity is read without a check", false, iw, ti, "		b, _, err := d.Read(name, statedir.MaxSetup)\n		return b, err", "		return os.ReadFile(filepath.Join(dir, name))"},
	{"the default directory follows a variable", false, iw, ti, "windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)", "os.Getenv(\"ProgramData\"), error(nil)\n	_ = windows.FOLDERID_ProgramData"},
	{"a renewal follows a junction", false, id, ti, "statedir.OpenRoot(s.dir, false)", "os.OpenRoot(s.dir)"},
	{"a renewal does not wait", false, id, ti, "return s.Dir.Rename(from, to)", "return s.root.Rename(from, to)"},
	{"identity.pem is read last", false, id, ti, "	raw, err := read(identityFile)", "	for _, n := range []string{caFile, scopeKeysFile, metaFile} {\n		_, _ = read(n)\n	}\n	raw, err := read(identityFile)"},
}

const (
	ws = "internal/winsec/winsec_windows.go"
	pl = "internal/winsec/place_windows.go"
	sw = "internal/statedir/windows.go"
	iu = "internal/fsutil/inuse_windows.go"
	iw = "internal/identity/owner_windows.go"
	id = "internal/identity/identity.go"
	tw = "./internal/winsec"
	ts = "./internal/statedir"
	ti = "./internal/identity"
)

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
	bad := 0
	for i, m := range mutations {
		b, err := os.ReadFile(m.file)
		if err != nil {
			return err
		}
		text := strings.ReplaceAll(string(b), "\r\n", "\n")
		if n := strings.Count(text, m.from); n != 1 {
			return fmt.Errorf("%s: found %d times", m.name, n)
		}
		if i%of != shard {
			continue
		}
		if err := os.WriteFile(m.file, []byte(strings.Replace(text, m.from, m.to, 1)), 0o600); err != nil { //nolint:gosec // the file named above
			return err
		}
		out, err := exec.Command("go", append([]string{"test", "-count=1", "-timeout=8m", "-vet=off"}, strings.Fields(m.args)...)...).CombinedOutput() //nolint:gosec // from the list above
		if err := os.WriteFile(m.file, b, 0o600); err != nil {                                                                                         //nolint:gosec // as above
			return err
		}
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
