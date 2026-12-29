package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
)

func TestWhichPackageCanEnrol(t *testing.T) {
	for _, c := range []struct {
		goos, pkg string
		ok        bool
	}{
		{"linux", "deb", true},
		{"linux", "rpm", true},
		{"linux", "container", true},
		{"windows", "msi", true},
		{"linux", "msi", false},
		{"darwin", "msi", false},
		{"windows", "deb", false},
		{"windows", "rpm", false},
		{"windows", "container", false},
		{"darwin", "deb", false},
		{"linux", "", false},
		{"windows", "", false},
		{"windows", "exe", false},
	} {
		core := enroltest.NewCore(t)
		deps := testEnrolDeps("")
		deps.platform = func() enrol.Platform {
			return enrol.Platform{OS: c.goos, Arch: "amd64", Package: c.pkg, Version: "1.0.0"}
		}
		var out, errb bytes.Buffer
		err := enrolCmd(t.Context(), []string{"--token", "mse1_package"}, &out, &errb, enrolEnv(core, t.TempDir()), deps)
		refused := err != nil && strings.Contains(err.Error(), "not built as a Meiscope package")
		if refused == c.ok {
			t.Errorf("%s on %s: %v", c.pkg, c.goos, err)
		}
		if n := core.Requests(enrol.EnrolPath); (n > 0) != c.ok {
			t.Errorf("%s on %s: %d requests to the core", c.pkg, c.goos, n)
		}
	}
}

// Only the build for the installer calls itself msi, whatever a linker flag says.
func TestTheProgramIsNotAnInstalledOne(t *testing.T) {
	if installed {
		t.Skip("this is the build for the installer")
	}
	if p := packaged("msi"); p != "" {
		t.Errorf("a build without the tag calls itself %q", p)
	}
	if p := packaged("deb"); p != "deb" {
		t.Errorf("deb became %q", p)
	}
}

// Windows can keep each command line in its log, where the code stays.
func TestTheCodeIsRefusedOnTheCommandLine(t *testing.T) {
	core := enroltest.NewCore(t)
	deps := testEnrolDeps("")
	deps.refuseTokenArg = true
	var out, errb bytes.Buffer
	err := enrolCmd(t.Context(), []string{"--token", "mse1_synthetic"}, &out, &errb, enrolEnv(core, t.TempDir()), deps)
	if err == nil || !strings.Contains(err.Error(), "--token-file -") || !strings.Contains(err.Error(), "new code") {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(err.Error()+out.String()+errb.String(), "mse1_synthetic") || core.Requests(enrol.EnrolPath) != 0 {
		t.Fatalf("the code was shown or used: %v %s %s", err, &out, &errb)
	}
}

func TestEnrolCoreURL(t *testing.T) {
	with := func(env func(string) string, url string) func(string) string {
		return func(k string) string {
			if k == "MEISCOPE_CORE_URL" {
				return url
			}
			return env(k)
		}
	}
	core := enroltest.NewCore(t)
	n := 0 // each code is good once
	for name, c := range map[string]struct{ setting, flag, want string }{
		"no setting":       {"", core.URL, ""},
		"the same":         {core.URL + "/", core.URL, ""},
		"another setting":  {"https://other.example", core.URL, "MEISCOPE_CORE_URL"},
		"not https":        {"", "http://core.example", "--core-url: must be an absolute https URL"},
		"with a login":     {"", "https://user:synthetic@core.example", "--core-url: must not carry"}, //nolint:gosec // not a real login
		"a damaged one":    {"", "https://user:synthetic@core.example\x7f", "--core-url: cannot be parsed"},
		"empty, a setting": {core.URL, "", ""},
	} {
		before := core.Requests(enrol.EnrolPath)
		n++
		_, _, err := runEnrol(t, with(enrolEnv(core, t.TempDir()), c.setting), "", "--token", fmt.Sprintf("mse1_core_url_%d", n), "--core-url", c.flag)
		if c.want == "" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "synthetic") || core.Requests(enrol.EnrolPath) != before {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Go reads these two itself, so their guards look at the process and never at
// the settings.
func TestGuardsLookAtTheProcess(t *testing.T) {
	old := settingsFrom
	t.Cleanup(func() { settingsFrom = old })
	loaded := 0
	settingsFrom = func(func(string) string) (func(string) string, []string, error) {
		loaded++
		return func(string) string { return "" }, nil, nil
	}
	var out, errb bytes.Buffer
	code := run(context.Background(), []string{"adapter", "list"}, &out, &errb, envOf(map[string]string{"GODEBUG": "http2debug=1"}))
	if code != 1 || !strings.Contains(errb.String(), "http2debug") || loaded != 0 {
		t.Errorf("exit %d, loaded %d: %s", code, loaded, errb.String())
	}
	errb.Reset()
	code = run(context.Background(), []string{"adapter", "list"}, &out, &errb, envOf(map[string]string{"GOTRACEBACK": "wer"}))
	if refused := code == 1 && strings.Contains(errb.String(), "GOTRACEBACK") && loaded == 0; refused != (runtime.GOOS == "windows") {
		t.Errorf("GOTRACEBACK: exit %d, loaded %d: %s", code, loaded, errb.String())
	}
}

func TestCrashReportGuard(t *testing.T) {
	for _, c := range []struct {
		goos, value string
		ok          bool
	}{
		{"windows", "wer", false},
		{"windows", "crash", false},
		{"windows", "", true},
		{"windows", "all", true},
		{"windows", "2", true},
		{"linux", "crash", true},
		{"linux", "wer", true},
	} {
		if err := crashReportGuard(c.goos, envOf(map[string]string{"GOTRACEBACK": c.value})); (err == nil) != c.ok {
			t.Errorf("%s, %q: %v", c.goos, c.value, err)
		}
	}
}

func TestSettingsTakeThePlaceOfTheEnvironment(t *testing.T) {
	old := settingsFrom
	t.Cleanup(func() { settingsFrom = old })
	process := envOf(map[string]string{"MEISCOPE_LOG_LEVEL": "loud"})
	call := func(args ...string) (int, string) {
		var out, errb bytes.Buffer
		return run(context.Background(), args, &out, &errb, process), out.String() + errb.String()
	}
	settingsFrom = func(func(string) string) (func(string) string, []string, error) {
		return envOf(map[string]string{"MEISCOPE_LOG_LEVEL": "silly"}), []string{"first synthetic", "second synthetic"}, nil
	}
	code, text := call("run")
	if code != 1 || !strings.Contains(text, "silly") || strings.Contains(text, "loud") {
		t.Errorf("exit %d: %s", code, text)
	}
	if !strings.Contains(text, "warning: first synthetic\n") || !strings.Contains(text, "warning: second synthetic\n") {
		t.Errorf("a warning is missing: %s", text)
	}
	settingsFrom = func(func(string) string) (func(string) string, []string, error) {
		return nil, nil, errors.New("synthetic: line 3")
	}
	if code, text := call("run"); code != 1 || !strings.Contains(text, "synthetic: line 3") {
		t.Errorf("a settings file that cannot be read: exit %d: %s", code, text)
	}
	for _, args := range [][]string{{"version"}, {"help"}, {"-h"}, {"--help"}} {
		if code, text := call(args...); code != 0 {
			t.Errorf("%v needs the settings: %s", args, text)
		}
	}
}
