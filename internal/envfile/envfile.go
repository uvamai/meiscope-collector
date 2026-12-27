// Package envfile reads a small KEY=VALUE settings file.
package envfile

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

const (
	// maxLine is the longest setting line, in bytes.
	maxLine = 4 << 10
	// maxFile is the longest file, in bytes.
	maxFile = 64 << 10
	// maxSettings is the most settings a file may set.
	maxSettings = 200
)

// Fixed error messages. A message never holds the value or an unknown name.
const (
	errFileTooLarge = "file is larger than 64 KiB"
	errLineTooLong  = "line is longer than 4 KiB"
	errInvalidUTF8  = "invalid UTF-8"
	errNoSeparator  = "not a setting line"
	errEmptyName    = "empty name"
	errNameControl  = "name contains a control character"
	errUnknownName  = "unknown name"
	errValueControl = "value contains a control character"
	errSetTwice     = "set more than once"
	errTooMany      = "more than 200 settings"
	errUnclosedQ    = "unclosed quote"
)

// Parse reads settings from r and returns them as a map. known decides which
// names are allowed; a name it rejects is an error. Empty lines and lines that
// start with "#" are skipped. The value is everything after the first "=" with
// the surrounding spaces and one pair of surrounding quotes removed; the name
// has its surrounding spaces removed. There are no escapes, variables,
// continued lines or "export" lines.
func Parse(r io.Reader, known func(name string) bool) (map[string]string, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFile {
		return nil, lineError{msg: errFileTooLarge}
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})

	out := make(map[string]string)
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSuffix(raw, "\r")
		n := i + 1
		if len(line) > maxLine {
			return nil, lineError{line: n, msg: errLineTooLong}
		}
		if !utf8.ValidString(line) {
			return nil, lineError{line: n, msg: errInvalidUTF8}
		}
		if s := strings.TrimSpace(line); s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return nil, lineError{line: n, msg: errNoSeparator}
		}
		name := strings.TrimSpace(line[:eq])
		value := strings.TrimSpace(line[eq+1:])
		if name == "" {
			return nil, lineError{line: n, msg: errEmptyName}
		}
		if hasControl(name) {
			return nil, lineError{line: n, msg: errNameControl}
		}
		if !known(name) {
			return nil, lineError{line: n, msg: errUnknownName}
		}
		if hasControl(value) {
			return nil, lineError{line: n, name: name, msg: errValueControl}
		}
		if _, ok := out[name]; ok {
			return nil, lineError{line: n, name: name, msg: errSetTwice}
		}
		if len(out) >= maxSettings {
			return nil, lineError{line: n, msg: errTooMany}
		}
		if v, ok := stripQuotes(value); ok {
			value = v
		} else {
			return nil, lineError{line: n, name: name, msg: errUnclosedQ}
		}
		out[name] = value
	}
	return out, nil
}

// hasControl reports whether s holds a control character or NUL.
func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if b := s[i]; b < 0x20 || b == 0x7F {
			return true
		}
	}
	return false
}

// stripQuotes removes one pair of matching single or double quotes around s.
// It reports false when a quote is opened but not closed.
func stripQuotes(s string) (string, bool) {
	if len(s) < 2 {
		if len(s) == 1 && (s[0] == '"' || s[0] == '\'') {
			return "", false
		}
		return s, true
	}
	if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
		return s[1 : len(s)-1], true
	}
	if s[0] == '"' || s[0] == '\'' {
		return "", false
	}
	return s, true
}

// lineError is a parse error with the line number and, when the name is known,
// the name. It never carries the value or an unknown name.
type lineError struct {
	line int
	name string
	msg  string
}

func (e lineError) Error() string {
	switch {
	case e.name != "":
		return fmt.Sprintf("line %d: %s: %s", e.line, e.name, e.msg)
	case e.line > 0:
		return fmt.Sprintf("line %d: %s", e.line, e.msg)
	default:
		return e.msg
	}
}
