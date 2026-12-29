package settings_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/settings"
)

func parse(t *testing.T, text string) (func(string) string, error) {
	t.Helper()
	return settings.Parse(strings.NewReader(text))
}

func TestParse(t *testing.T) {
	get, err := parse(t, "# a comment\r\nMEISCOPE_CORE_URL=https://core.example\r\n"+
		`MEISCOPE_CREDENTIAL_FILE='D:\Secrets\credentials.age'`+"\r\nMEISCOPE_LOG_LEVEL=\r\n")
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{ //nolint:gosec // paths
		"MEISCOPE_CORE_URL": "https://core.example", "MEISCOPE_CREDENTIAL_FILE": `D:\Secrets\credentials.age`,
		"MEISCOPE_LOG_LEVEL": "", "MEISCOPE_HEALTH_ADDR": "", "PATH": "",
	} {
		if got := get(name); got != want {
			t.Errorf("%s is %q, want %q", name, got, want)
		}
	}
}

// TestTemplate: a new installation has no settings, and each one that the file
// shows can be used as it stands there.
func TestTemplate(t *testing.T) {
	examples := 0
	for line := range strings.Lines(settings.Template) {
		if !strings.HasPrefix(line, "#") || !strings.HasSuffix(line, "\r\n") {
			t.Errorf("%q is not a comment", line)
		}
		if name, ok := strings.CutPrefix(line, "#MEISCOPE_"); ok {
			examples++
			if _, err := parse(t, "MEISCOPE_"+name); err != nil {
				t.Errorf("%q: %v", line, err)
			}
		}
	}
	if _, err := parse(t, settings.Template); err != nil || examples == 0 {
		t.Errorf("%v, %d examples", err, examples)
	}
}

// Each of these names moves something out of the fixed folders, or gives the
// collector a file that nobody checks. The usual place is refused too.
func TestRefusedSettings(t *testing.T) {
	const state = `C:\ProgramData\Meiscope Collector\state`
	for name, want := range map[string]string{
		"MEISCOPE_STATE_DIR":                state,
		"MEISCOPE_BUFFER_DIR":               state + `\buffer`,
		"MEISCOPE_SCOPE_STATE_FILE":         state + `\scope-versions.json`,
		"MEISCOPE_CT_STATE_FILE":            state + `\ct-state.json`,
		"MEISCOPE_ADAPTER_STATE_FILE":       state + `\adapter.json`,
		"MEISCOPE_SCOPE_FILE":               `C:\scope.json`,
		"MEISCOPE_SCOPE_KEYS":               `C:\keys.json`,
		"MEISCOPE_RECEIVER_DIR":             `C:\spool`,
		"MEISCOPE_RECEIVER_ENABLED":         "true",
		"MEISCOPE_RECEIVER_ADDR":            "127.0.0.1:9000",
		"MEISCOPE_RECEIVER_TOKEN_REF":       "synthetic_ref",
		"MEISCOPE_RECEIVER_RATE":            "7",
		"MEISCOPE_RECEIVER_MAX_SPOOL_BYTES": "7000",
		"HTTPS_PROXY":                       "http://proxy.example:3128",
		"HTTP_PROXY":                        "http://proxy.example:3128",
		"NO_PROXY":                          "host.example",
		"https_proxy":                       "http://proxy.example:3128",
		"http_proxy":                        "http://proxy.example:3128",
		"no_proxy":                          "host.example",
	} {
		_, err := parse(t, name+"='"+want+"'\n")
		if err == nil || !strings.HasPrefix(err.Error(), name+": ") || strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if strings.HasSuffix(strings.ToUpper(name), "_PROXY") && !strings.Contains(err.Error(), "MEISCOPE_PROXY_URL") {
			t.Errorf("%s: the text does not name the setting to use: %v", name, err)
		}
		if _, err := parse(t, name+"=\n"); err == nil {
			t.Errorf("%s without a value is accepted", name)
		}
	}
}

func TestUnknownSettings(t *testing.T) {
	for _, name := range []string{"MEISCOPE_STATEDIR", "GODEBUG", "MEISCOPE_DEV_CREDENTIAL_X", "PATH", "meiscope_core_url"} {
		if _, err := parse(t, "\n"+name+"=synthetic\n"); err == nil || !strings.Contains(err.Error(), "line 2") || strings.Contains(err.Error(), "synthetic") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPathsOnThisMachineOnly(t *testing.T) {
	for _, name := range []string{"MEISCOPE_CREDENTIAL_FILE", "MEISCOPE_CREDENTIAL_KEY_FILE", "MEISCOPE_CA_BUNDLE"} {
		for value, ok := range map[string]bool{
			`C:\Secrets\a.age`: true, `d:\a`: true, "": true,
			`\\server\share\a`: false, `//server/share/a`: false, `\\?\C:\a`: false, `\\.\pipe\a`: false, `\??\C:\a`: false,
			`C:a`: false, `C:folder\a`: false, `folder\a`: false, `a`: false, `..\a`: false, `\a`: false, `/a`: false, `C:/a`: false, `C:\a:stream`: false,
			`C:\x\..\a`: false, `C:\.\a`: false, `C:\x\\a`: false, `C:\a\`: false, `C:\`: false, `1:\a`: false,
		} {
			_, err := parse(t, name+"='"+value+"'\n")
			if (err == nil) != ok {
				t.Errorf("%s=%s: %v", name, value, err)
			}
			if err != nil && (!strings.HasPrefix(err.Error(), name) || len(value) > 3 && strings.Contains(err.Error(), value)) {
				t.Errorf("%s=%s: %v", name, value, err)
			}
		}
	}
}

func TestNotUsed(t *testing.T) {
	got := settings.NotUsed([]string{
		"PATH=x", "MEISCOPE_INTERNAL_DENY=192.0.2.1", "Meiscope_Core_Url=synthetic", "MEISCOPE_UNKNOWN=1", "MEISCOPE_LOG_LEVEL=", "=C:=C:\\",
		"MEISCOPE_CREDENTIAL_KEY_FILE=synthetic", "MEISCOPE_CREDENTIAL_FILE=synthetic", "MEISCOPE_CA_BUNDLE=synthetic",
		"https_proxy=synthetic", "HTTPS_PROXY=synthetic", "No_Proxy=synthetic",
		"MEISCOPE_STATE_DIR=synthetic", "MEISCOPE_SCOPE_FILE=synthetic", "MEISCOPE_RECEIVER_ENABLED=true", "MEISCOPE_BUFFER_DIR=",
	})
	const are = "these settings of the environment are not used: "
	want := []string{
		are + "MEISCOPE_CA_BUNDLE, MEISCOPE_CORE_URL, MEISCOPE_CREDENTIAL_FILE, MEISCOPE_CREDENTIAL_KEY_FILE, MEISCOPE_INTERNAL_DENY; write them into the settings file",
		are + "HTTPS_PROXY, NO_PROXY; in the settings file use MEISCOPE_PROXY_URL, and MEISCOPE_NO_PROXY for hosts that are called directly",
		are + "MEISCOPE_RECEIVER_ENABLED, MEISCOPE_SCOPE_FILE, MEISCOPE_STATE_DIR; an installed collector does not have them",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got := settings.NotUsed([]string{"PATH=x", "MEISCOPE_LOG_LEVEL="}); len(got) != 0 {
		t.Fatalf("nothing is set: %q", got)
	}
}

// A new setting has to be put in the list of this package, where somebody
// decides what it may do in an installed collector on Windows.
func TestEverySettingIsInTheList(t *testing.T) {
	inQuotes := regexp.MustCompile("[\"`](MEISCOPE_[A-Z0-9_]+)[\"`]")
	used := map[string]string{}
	for _, dir := range []string{"cmd", "internal", "pkg"} {
		err := filepath.WalkDir(filepath.Join("..", "..", dir), func(path string, e fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel := filepath.ToSlash(path)
			if e.IsDir() && (e.Name() == "testdata" || strings.HasSuffix(rel, "internal/settings") || strings.HasSuffix(rel, "/submittest")) {
				return filepath.SkipDir
			}
			if e.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			b, err := os.ReadFile(path) //nolint:gosec // the source of this program
			for _, m := range inQuotes.FindAllStringSubmatch(string(b), -1) {
				used[m[1]] = rel
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// Credentials of a development build, with which a release build stops, and
	// switches of the core that a text names.
	for name := range used {
		if strings.HasPrefix(name, "MEISCOPE_DEV_CREDENTIAL_") || strings.HasPrefix(name, "MEISCOPE_FEATURE_") || strings.HasPrefix(name, "MEISCOPE_TEST_") {
			delete(used, name)
		}
	}
	listed := slices.DeleteFunc(settings.Names(), func(n string) bool { return !strings.HasPrefix(n, "MEISCOPE_") })
	for name, file := range used {
		if !slices.Contains(listed, name) {
			t.Errorf("%s (%s) is not in the list of package settings: say there what it may do", name, file)
		}
	}
	for _, name := range listed {
		if used[name] == "" {
			t.Errorf("%s is in the list, but nothing reads it", name)
		}
	}
	if len(used) < 30 {
		t.Errorf("only %d settings found in the source", len(used))
	}
}

// mayRead are the places that read the environment themselves, and how often. A read
// goes past the settings file, and nobody would notice that in an installed collector.
var mayRead = map[string]int{
	"cmd/meiscope-collector/main.go main: os.Getenv":                          1, // hands it to the commands as getenv
	"cmd/meiscope-collector/settings_msi_windows.go settingsFrom: os.Environ": 1, // warns about what is not used
	"cmd/meiscope-collector/creds_release.go devCredentialGuard: os.Environ":  1, // refuses the credentials of a development build
	"internal/egress/egress.go environment: net/http.ProxyFromEnvironment":    1, // until IgnoreEnvironment is called
	"internal/ct/state.go Save: os.CreateTemp":                                1, // beside the file, never in the directory of the environment
	"internal/fsutil/fsutil.go createTemp: os.CreateTemp":                     1, // the same
	"internal/fsutil/fulldisk/fulldisk.go Dirs: os.Getenv":                    1, // for tests, as all below
	"internal/fsutil/fulldisk/fulldisk.go Temp: os.MkdirTemp":                 1,
	"internal/statedir/lockelsewhere/lockelsewhere.go init: os.Getenv":        3,
	"internal/statedir/lockelsewhere/lockelsewhere.go start: os.Environ":      1,
	"internal/submit/submittest/fakecore.go SpecPath: os.Getenv":              1,
}

func TestOnlyTheStartReadsTheEnvironment(t *testing.T) {
	root := filepath.Join("..", "..")
	found := map[string]int{}
	for _, dir := range []string{"cmd", "internal", "pkg"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			b, err := os.ReadFile(path) //nolint:gosec // the source of this program
			if err != nil {
				return err
			}
			countReads(t, filepath.ToSlash(rel), string(b), found)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, wrong := range notAsListed(found) {
		t.Error(wrong)
	}
}

// notAsListed compares the reads that were found with mayRead.
func notAsListed(found map[string]int) []string {
	var wrong []string
	for _, place := range slices.Sorted(maps.Keys(found)) {
		if found[place] > mayRead[place] {
			wrong = append(wrong, fmt.Sprintf("%s, %d times, may be %d: take the setting from getenv, which an installed collector fills from its settings file", place, found[place], mayRead[place]))
		}
	}
	for _, place := range slices.Sorted(maps.Keys(mayRead)) {
		if found[place] < mayRead[place] {
			wrong = append(wrong, fmt.Sprintf("%s, %d times, not %d any more: correct the list", place, found[place], mayRead[place]))
		}
	}
	return wrong
}

// environmentReaders are the functions that read the environment, by package. Those
// for directories and the proxy read it without saying so.
var environmentReaders = map[string][]string{
	"os":                                {"Getenv", "LookupEnv", "Environ", "ExpandEnv", "UserHomeDir", "UserCacheDir", "UserConfigDir", "TempDir", "MkdirTemp", "CreateTemp"},
	"syscall":                           {"Getenv", "Environ", "GetEnvironmentVariable", "GetEnvironmentStrings"},
	"golang.org/x/sys/unix":             {"Getenv", "Environ"},
	"golang.org/x/sys/windows":          {"Getenv", "Environ", "GetEnvironmentVariable", "GetEnvironmentStrings", "ExpandEnvironmentStrings", "CreateEnvironmentBlock", "GetTempPath"},
	"golang.org/x/sys/windows/registry": {"ExpandString"},
	"net/http":                          {"ProxyFromEnvironment"},
	"golang.org/x/net/http/httpproxy":   {"FromEnvironment"},
}

// countReads counts, in the source of a Go file for any system, each use of what
// reads the environment, by file, declaration and function. It also counts a use
// under a name that would hide one: these packages keep their own name.
func countReads(t *testing.T, file, src string, found map[string]int) {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), file, src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	packages := map[string]string{}
	for _, i := range f.Imports {
		p := strings.Trim(i.Path.Value, "\"`")
		if environmentReaders[p] == nil {
			continue
		}
		if i.Name != nil {
			found[file+": the package "+p+" under the name "+i.Name.Name]++
			continue
		}
		packages[path.Base(p)] = p
	}
	look := func(in string, n ast.Node) {
		ast.Inspect(n, func(n ast.Node) bool {
			s, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			x, _ := s.X.(*ast.Ident)
			switch {
			case x != nil && slices.Contains(environmentReaders[packages[x.Name]], s.Sel.Name):
				found[file+" "+in+": "+packages[x.Name]+"."+s.Sel.Name]++
			case s.Sel.Name == "Environ" && (x == nil || packages[x.Name] == ""): // of a command or of a token
				found[file+" "+in+": Environ of something else"]++
			}
			return true
		})
	}
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			look(d.Name.Name, d)
		case *ast.GenDecl:
			for _, s := range d.Specs {
				if v, ok := s.(*ast.ValueSpec); ok {
					look(v.Names[0].Name, v)
				} else {
					look("a type", s)
				}
			}
		}
	}
}

// TestCountReads: ways to read the environment in the files that may read it once,
// and in a new one. Each must be one more than mayRead says.
func TestCountReads(t *testing.T) {
	const cmd = "cmd/meiscope-collector/"
	for name, c := range map[string]struct{ file, old, now string }{
		"a second time in main":             {cmd + "main.go", "\tcode := run(", "\t_ = os.Getenv(\"MEISCOPE_STATE_DIR\")\n\tcode := run("},
		"in another function of main.go":    {cmd + "main.go", "\tdir := stateDir(getenv)\n", "\tdir := os.Getenv(\"MEISCOPE_STATE_DIR\")\n"},
		"handed on in creds_release.go":     {cmd + "creds_release.go", "fileSource(getenv)", "fileSource(os.Getenv)"},
		"another call in the same function": {cmd + "creds_release.go", "\tfor _, kv := range os.Environ() {\n", "\tos.Getenv(\"X\")\n\tfor _, kv := range os.Environ() {\n"},
		"a new file":                        {"", "", "import \"os\"\nvar x = os.Getenv(\"X\")\n"},
		"with a dot":                        {"", "", "import . \"os\"\nvar x = Getenv(\"X\")\n"},
		"with a dot and other quotes":       {"", "", "import . `os`\nvar x = Getenv(\"X\")\n"},
		"under another name":                {"", "", "import system \"os\"\nvar x = system.Getenv(\"X\")\n"},
		"LookupEnv":                         {"", "", "import \"os\"\nfunc f() { os.LookupEnv(\"X\") }\n"},
		"the home directory":                {"", "", "import \"os\"\nfunc f() { os.UserHomeDir() }\n"},
		"the directory for temporary files": {"", "", "import \"os\"\nvar x = os.TempDir\n"},
		"a temporary directory":             {"", "", "import \"os\"\nfunc f() { os.MkdirTemp(\"\", \"x\") }\n"},
		"the proxy":                         {"", "", "import \"net/http\"\nvar x = http.ProxyFromEnvironment\n"},
		"the proxy, by the other package":   {"", "", "import \"golang.org/x/net/http/httpproxy\"\nvar x = httpproxy.FromEnvironment()\n"},
		"a text of Windows":                 {"", "", "import \"golang.org/x/sys/windows\"\nvar x = windows.ExpandEnvironmentStrings\n"},
		"a text of the registry":            {"", "", "import \"golang.org/x/sys/windows/registry\"\nvar x, _ = registry.ExpandString(\"%X%\")\n"},
		"syscall":                           {"", "", "import \"syscall\"\nfunc f() { syscall.Getenv(\"X\") }\n"},
		"the environment of a command":      {"", "", "import \"os/exec\"\nfunc f(c *exec.Cmd) { c.Environ() }\n"},
		"in a type":                         {"", "", "import \"os\"\ntype x [len(os.Getenv(\"X\"))]int\n"},
	} {
		file, src := c.file, "package x\n"+c.now
		if file == "" {
			file = "internal/submit/zz.go"
		} else {
			b, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(file))) //nolint:gosec // the source of this program
			if err != nil {
				t.Fatal(err)
			}
			if src = strings.ReplaceAll(string(b), "\r\n", "\n"); strings.Count(src, c.old) != 1 {
				t.Errorf("%s: %q is %d times in %s", name, c.old, strings.Count(src, c.old), file)
				continue
			}
			src = strings.Replace(src, c.old, c.now, 1)
		}
		found := maps.Clone(mayRead)
		for place := range found {
			if strings.HasPrefix(place, file+" ") {
				delete(found, place)
			}
		}
		countReads(t, file, src, found)
		if wrong := notAsListed(found); len(wrong) != 1 {
			t.Errorf("%s: %q", name, wrong)
		}
	}

	found := map[string]int{}
	countReads(t, "x.go", "package x\nimport (\n\t\"os\"\n\t\"net/http\"\n)\nfunc f() { os.Open(\"os.Getenv\"); http.Get(\"x\"); getenv(\"X\") }\n", found)
	if len(found) != 0 {
		t.Errorf("found %v where nothing is read", found)
	}
	if wrong := notAsListed(found); len(wrong) != len(mayRead) {
		t.Errorf("a place that is gone stays in the list: %q", wrong)
	}
}
