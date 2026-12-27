package envfile_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/envfile"
)

// envPath is the packaged example, relative to this package directory.
var envPath = filepath.Join("..", "..", "packaging", "collector.env")

func knownName(name string) bool { return strings.HasPrefix(name, "MEISCOPE_") }

// The packaged environment file has every setting commented out, so it parses
// to no settings.
func TestParseCollectorEnv(t *testing.T) {
	b, err := os.ReadFile(envPath) //nolint:gosec // a file of the repository
	if err != nil {
		t.Fatal(err)
	}
	got, err := envfile.Parse(bytes.NewReader(b), knownName)
	if err != nil {
		t.Fatalf("parse %s: %v", envPath, err)
	}
	if len(got) != 0 {
		t.Fatalf("all settings are commented out, got %v", got)
	}
}

// With every commented-out setting switched on, the same file parses to the
// settings it describes.
func TestParseCollectorEnvSwitchedOn(t *testing.T) {
	b, err := os.ReadFile(envPath) //nolint:gosec // a file of the repository
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "#MEISCOPE_") {
			line = line[1:]
		}
		lines = append(lines, line)
	}
	got, err := envfile.Parse(strings.NewReader(strings.Join(lines, "\n")), knownName)
	if err != nil {
		t.Fatalf("parse %s with settings on: %v", envPath, err)
	}
	want := map[string]string{
		"MEISCOPE_CORE_URL":      "https://meiscope.example.internal",
		"MEISCOPE_CA_BUNDLE":     "/etc/meiscope-collector/core-ca.pem",
		"MEISCOPE_SCOPE_REFRESH": "5m",
		"MEISCOPE_CT_INTERVAL":   "1h",
		"MEISCOPE_HEALTH_ADDR":   "127.0.0.1:8090",
		"MEISCOPE_STATUS_REMOTE": "false",
		"MEISCOPE_LOG_LEVEL":     "info",
		"MEISCOPE_LOG_FORMAT":    "json",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseValues(t *testing.T) {
	known := func(name string) bool { return name == "KEY" }
	cases := []struct {
		in   string
		want string
	}{
		{"KEY=value", "value"},
		{"KEY= value ", "value"},
		{`KEY="value"`, "value"},
		{"KEY='value'", "value"},
		{"KEY= ' spaced ' ", " spaced "},
		{`KEY=a\b`, `a\b`},
		{"KEY=$HOME", "$HOME"},
		{"KEY=", ""},
		{`KEY=""`, ""},
		{"KEY=value\n", "value"},
		{"KEY=value\r\n", "value"},
		{"\xEF\xBB\xBFKEY=value", "value"},
		{"# comment\nKEY=value", "value"},
		{"\n\nKEY=value\n\n", "value"},
		{"  KEY = value  ", "value"},
		{"\tKEY\t=\tvalue\t", "value"},
	}
	for _, c := range cases {
		got, err := envfile.Parse(strings.NewReader(c.in), known)
		if err != nil {
			t.Fatalf("%q: %v", c.in, err)
		}
		if got["KEY"] != c.want {
			t.Fatalf("%q: got %q, want %q", c.in, got["KEY"], c.want)
		}
	}
}

func TestParseMultiple(t *testing.T) {
	known := func(name string) bool { return name == "A" || name == "B" }
	got, err := envfile.Parse(strings.NewReader("A=1\nB=2\n"), known)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, map[string]string{"A": "1", "B": "2"}) {
		t.Fatalf("got %v", got)
	}
}

func TestParseErrors(t *testing.T) {
	known := func(name string) bool { return name == "KEY" }
	cases := []struct {
		in   string
		want string
	}{
		{"noequals", "not a setting line"},
		{"=value", "empty name"},
		{"UNKNOWN=x", "unknown name"},
		{"KEY=1\nKEY=2", "set more than once"},
		{"KEY=a\x00b", "value contains a control character"},
		{"KE\x01Y=x", "name contains a control character"},
		{"KEY=a\x0b", "value contains a control character"},
		{"KEY=a\tb", "value contains a control character"},
		{"KEY=\u0080", "value contains a control character"},
		{"KEY=\u0085", "value contains a control character"},
		{"KEY=\u009f", "value contains a control character"},
		{"KEY=\xff\xfe", "invalid UTF-8"},
		{`KEY="abc`, "unclosed quote"},
	}
	for _, c := range cases {
		_, err := envfile.Parse(strings.NewReader(c.in), known)
		if err == nil {
			t.Fatalf("%q: want an error", c.in)
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%q: error %q does not contain %q", c.in, err.Error(), c.want)
		}
	}
}

func TestParseErrorLineNumber(t *testing.T) {
	known := func(name string) bool { return name == "KEY" }
	_, err := envfile.Parse(strings.NewReader("# c\nKEY=1\nbad line\n"), known)
	if err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Fatalf("want the line number 3, got %v", err)
	}
}

// An error names a known name but never the value or an unknown name.
func TestParseErrorRedacts(t *testing.T) {
	known := func(name string) bool { return name == "KEY" }

	_, err := envfile.Parse(strings.NewReader("SECRET=password"), known)
	if err == nil {
		t.Fatal("want an error")
	}
	msg := err.Error()
	if strings.Contains(msg, "SECRET") || strings.Contains(msg, "password") {
		t.Fatalf("unknown name or value leaked: %q", msg)
	}

	_, err = envfile.Parse(strings.NewReader(`KEY="topsecret`), known)
	if err == nil {
		t.Fatal("want an error")
	}
	msg = err.Error()
	if !strings.Contains(msg, "KEY") {
		t.Fatalf("a known name must be named: %q", msg)
	}
	if strings.Contains(msg, "topsecret") {
		t.Fatalf("value leaked: %q", msg)
	}
}

func TestParseLineTooLong(t *testing.T) {
	known := func(name string) bool { return name == "KEY" }
	line := "KEY=" + strings.Repeat("a", 4096)
	_, err := envfile.Parse(strings.NewReader(line), known)
	if err == nil || !strings.Contains(err.Error(), "4 KiB") {
		t.Fatalf("want a line-length error, got %v", err)
	}
}

func TestParseFileTooLarge(t *testing.T) {
	known := func(name string) bool { return name == "KEY" }
	in := strings.Repeat("x", 1<<16+1) // 64 KiB plus one byte
	_, err := envfile.Parse(strings.NewReader(in), known)
	if err == nil || !strings.Contains(err.Error(), "64 KiB") {
		t.Fatalf("want a file-size error, got %v", err)
	}
}

func TestParseTooManySettings(t *testing.T) {
	known := func(string) bool { return true }
	var b strings.Builder
	for i := 0; i < 201; i++ {
		fmt.Fprintf(&b, "K%d=v\n", i)
	}
	_, err := envfile.Parse(strings.NewReader(b.String()), known)
	if err == nil || !strings.Contains(err.Error(), "200 settings") {
		t.Fatalf("want a settings-count error, got %v", err)
	}
}
