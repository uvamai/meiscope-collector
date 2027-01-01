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
		"MEISCOPE_CORE_URL":       "https://meiscope.example.internal",
		"MEISCOPE_CA_BUNDLE":      "/etc/meiscope-collector/core-ca.pem",
		"MEISCOPE_SCOPE_REFRESH":  "5m",
		"MEISCOPE_CT_INTERVAL":    "1h",
		"MEISCOPE_INTERNAL_ALLOW": "10.20.7.14,10.20.9.0/28,fd00::/8",
		"MEISCOPE_INTERNAL_DENY":  "192.0.2.10",
		"MEISCOPE_HEALTH_ADDR":    "127.0.0.1:8090",
		"MEISCOPE_STATUS_REMOTE":  "false",
		"MEISCOPE_LOG_LEVEL":      "info",
		"MEISCOPE_LOG_FORMAT":     "json",
		"MEISCOPE_NETWORK_SEARCH": "false",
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

// TestBackslashOutsideQuotes: a backslash is kept inside single quotes and
// refused anywhere outside quotes.
func TestBackslashOutsideQuotes(t *testing.T) {
	known := func(name string) bool { return name == "KEY" }

	got, err := envfile.Parse(strings.NewReader(`KEY='C:\x'`), known)
	if err != nil || got["KEY"] != `C:\x` {
		t.Fatalf("single quotes: got %v, %v", got, err)
	}
	for _, in := range []string{`KEY=a\b`, `KEY=C:\x`, `KEY=http://D\u:p@h`} {
		_, err := envfile.Parse(strings.NewReader(in), known)
		if err == nil || !strings.Contains(err.Error(), "backslash outside quotes") {
			t.Fatalf("%q: want a backslash error, got %v", in, err)
		}
	}
}

// TestQuoteInsideOwnQuotes: the same quote character again inside a quoted
// value is refused.
func TestQuoteInsideOwnQuotes(t *testing.T) {
	known := func(name string) bool { return name == "KEY" }
	for _, in := range []string{`KEY="a" "b"`, `KEY='it's'`} {
		_, err := envfile.Parse(strings.NewReader(in), known)
		if err == nil || !strings.Contains(err.Error(), "a quote inside its own quotes") {
			t.Fatalf("%q: want a quote error, got %v", in, err)
		}
	}
}

// TestDoubleQuoteBackslash: in double quotes a backslash before an ordinary
// character is kept, and one before a quote, backslash, backquote or dollar,
// or at the end, is refused.
func TestDoubleQuoteBackslash(t *testing.T) {
	known := func(name string) bool { return name == "KEY" }

	got, err := envfile.Parse(strings.NewReader(`KEY="C:\x"`), known)
	if err != nil || got["KEY"] != `C:\x` {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, in := range []string{
		`KEY="a\"b"`,
		`KEY="a\\b"`,
		"KEY=\"a\\`b\"",
		`KEY="a\$b"`,
		`KEY="abc\"`,
	} {
		_, err := envfile.Parse(strings.NewReader(in), known)
		if err == nil || !strings.Contains(err.Error(), "backslash before a quote") {
			t.Fatalf("%q: want a backslash error, got %v", in, err)
		}
	}
}

// TestCarriageReturn: a carriage return is only allowed at the end of a line,
// also in a comment.
func TestCarriageReturn(t *testing.T) {
	known := func(name string) bool { return name == "KEY" }

	got, err := envfile.Parse(strings.NewReader("KEY=value\r\n"), known)
	if err != nil || got["KEY"] != "value" {
		t.Fatalf("trailing: got %v, %v", got, err)
	}
	for _, in := range []string{"KEY=a\rb", "# c\rx\nKEY=value"} {
		_, err := envfile.Parse(strings.NewReader(in), known)
		if err == nil || !strings.Contains(err.Error(), "carriage return") {
			t.Fatalf("%q: want a carriage-return error, got %v", in, err)
		}
	}
}

// TestCommentEndsInBackslash: a comment that ends in a backslash is refused.
func TestCommentEndsInBackslash(t *testing.T) {
	known := func(name string) bool { return name == "KEY" }

	_, err := envfile.Parse(strings.NewReader("# a comment\\\nKEY=value"), known)
	if err == nil || !strings.Contains(err.Error(), "comment ends in a backslash") {
		t.Fatalf("want a comment error, got %v", err)
	}
	got, err := envfile.Parse(strings.NewReader("# a comment\nKEY=value"), known)
	if err != nil || got["KEY"] != "value" {
		t.Fatalf("plain comment: got %v, %v", got, err)
	}
}

// TestLineLengthBoundary: a line of exactly the longest length is accepted and
// one byte more is refused.
func TestLineLengthBoundary(t *testing.T) {
	known := func(name string) bool { return name == "KEY" }

	long := strings.Repeat("a", 4092) // "KEY=" plus 4092 is 4096 bytes
	got, err := envfile.Parse(strings.NewReader("KEY="+long), known)
	if err != nil || got["KEY"] != long {
		t.Fatalf("longest line: got %d bytes, err %v", len(got["KEY"]), err)
	}
	_, err = envfile.Parse(strings.NewReader("KEY="+long+"a"), known)
	if err == nil || !strings.Contains(err.Error(), "4 KiB") {
		t.Fatalf("want a line-length error, got %v", err)
	}
}

// TestValueWithEquals: the first "=" separates, the rest stays in the value.
func TestValueWithEquals(t *testing.T) {
	known := func(name string) bool { return name == "KEY" }
	got, err := envfile.Parse(strings.NewReader("KEY=a=b"), known)
	if err != nil || got["KEY"] != "a=b" {
		t.Fatalf("got %v, %v", got, err)
	}
}

// TestValueOneQuote: a value of one quote character alone is unclosed.
func TestValueOneQuote(t *testing.T) {
	known := func(name string) bool { return name == "KEY" }
	for _, in := range []string{`KEY="`, `KEY='`} {
		_, err := envfile.Parse(strings.NewReader(in), known)
		if err == nil || !strings.Contains(err.Error(), "unclosed quote") {
			t.Fatalf("%q: want an unclosed-quote error, got %v", in, err)
		}
	}
}

// TestCommentAfterSpaces: "#" after spaces starts a comment.
func TestCommentAfterSpaces(t *testing.T) {
	known := func(name string) bool { return name == "KEY" }
	got, err := envfile.Parse(strings.NewReader("   # comment\nKEY=value"), known)
	if err != nil || got["KEY"] != "value" {
		t.Fatalf("got %v, %v", got, err)
	}
}
