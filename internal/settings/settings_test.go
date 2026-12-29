package settings_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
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

// What reads the environment itself goes past the settings file, and nobody would
// notice in an installed collector. The list says who may.
func TestOnlyTheStartReadsTheEnvironment(t *testing.T) {
	may := map[string]bool{ // true: seen
		"cmd/meiscope-collector/main.go":                   false, // hands it to the commands as getenv
		"cmd/meiscope-collector/settings_msi_windows.go":   false, // warns about what is not used
		"cmd/meiscope-collector/creds_release.go":          false, // refuses the credentials of a development build
		"internal/fsutil/fulldisk/fulldisk.go":             false, // for tests
		"internal/statedir/lockelsewhere/lockelsewhere.go": false, // for tests
		"internal/submit/submittest/fakecore.go":           false, // for tests
	}
	root := filepath.Join("..", "..")
	for _, dir := range []string{"cmd", "internal", "pkg"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			for _, call := range environmentReads(t, path) {
				if _, ok := may[rel]; !ok {
					t.Errorf("%s uses %s: take the setting from getenv, which an installed collector fills from its settings file", rel, call)
				}
				may[rel] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for file, seen := range may {
		if !seen {
			t.Errorf("%s does not read the environment any more: take it off the list", file)
		}
	}
}

// environmentReads finds, in a Go file for any system, what reads the
// environment, whatever name the package has there.
func environmentReads(t *testing.T, path string) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	packages := map[string]string{}
	for _, i := range f.Imports {
		p := strings.Trim(i.Path.Value, `"`)
		switch p {
		case "os", "syscall", "golang.org/x/sys/windows", "golang.org/x/sys/unix":
			name := p[strings.LastIndex(p, "/")+1:]
			if i.Name != nil {
				name = i.Name.Name
			}
			packages[name] = p
		}
	}
	var found []string
	ast.Inspect(f, func(n ast.Node) bool {
		s, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if x, ok := s.X.(*ast.Ident); ok && packages[x.Name] != "" {
			switch s.Sel.Name {
			case "Getenv", "LookupEnv", "Environ", "ExpandEnv", "GetEnvironmentVariable", "GetEnvironmentStrings":
				found = append(found, packages[x.Name]+"."+s.Sel.Name)
			}
		}
		return true
	})
	return found
}

func TestEnvironmentReads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.go")
	const src = "package x\nimport (\n\tsystem \"os\"\n\t\"syscall\"\n)\nvar get = system.Getenv\nfunc f() { syscall.Getenv(\"A\"); system.Open(\"os.Getenv\") }\n"
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := environmentReads(t, path); !slices.Equal(got, []string{"os.Getenv", "syscall.Getenv"}) {
		t.Fatalf("%q", got)
	}
}
