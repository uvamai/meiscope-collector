// Package envfile reads a small KEY=VALUE settings file.
package envfile

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"unicode"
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
	errFileTooLarge     = "file is larger than 64 KiB"
	errLineTooLong      = "line is longer than 4 KiB"
	errInvalidUTF8      = "invalid UTF-8"
	errNoSeparator      = "not a setting line"
	errEmptyName        = "empty name"
	errNameControl      = "name contains a control character"
	errUnknownName      = "unknown name"
	errValueControl     = "value contains a control character"
	errSetTwice         = "set more than once"
	errTooMany          = "more than 200 settings"
	errUnclosedQ        = "unclosed quote"
	errBackslash        = "backslash outside quotes"
	errQuoteAgain       = "a quote inside its own quotes"
	errBadEscape        = "backslash before a quote, backslash, backquote or dollar in double quotes"
	errCarriageReturn   = "carriage return inside the line"
	errCommentBackslash = "comment ends in a backslash"
)

// Parse reads settings from r and returns them as a map. known decides which
// names are allowed; a name it rejects is an error. Empty lines and lines that
// start with "#" are skipped. The value is everything after the first "=" with
// the surrounding spaces removed; the name has its surrounding spaces removed.
// A value may be quoted with single or double quotes, which are removed. A
// backslash outside quotes, a quote that appears again inside its own quotes,
// and a backslash before a quote, backslash, backquote or dollar in double
// quotes are refused; write a Windows path in single quotes. A carriage return
// must be only at the end of a line, and a comment must not end in a backslash.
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
		if strings.IndexByte(line, '\r') >= 0 {
			return nil, lineError{line: n, msg: errCarriageReturn}
		}
		if s := strings.TrimSpace(line); s == "" || strings.HasPrefix(s, "#") {
			if strings.HasSuffix(s, "\\") {
				return nil, lineError{line: n, msg: errCommentBackslash}
			}
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return nil, lineError{line: n, msg: errNoSeparator}
		}
		name := strings.Trim(line[:eq], " \t")
		value := strings.Trim(line[eq+1:], " \t")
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
		v, msg := unquoteValue(value)
		if msg != "" {
			return nil, lineError{line: n, name: name, msg: msg}
		}
		out[name] = v
	}
	return out, nil
}

// hasControl reports whether s holds a control character.
func hasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// unquoteValue returns a value with its surrounding quotes, if any, removed. A
// backslash outside quotes, a quote that appears again inside its own quotes,
// and a backslash before a quote, backslash, backquote or dollar in double
// quotes are refused: the second result is then a fixed error message.
func unquoteValue(v string) (string, string) {
	if v == "" {
		return "", ""
	}
	q := v[0]
	if q != '"' && q != '\'' {
		if strings.IndexByte(v, '\\') >= 0 {
			return "", errBackslash
		}
		return v, ""
	}
	if len(v) < 2 || v[len(v)-1] != q {
		return "", errUnclosedQ
	}
	inner := v[1 : len(v)-1]
	if q == '\'' {
		if strings.IndexByte(inner, '\'') >= 0 {
			return "", errQuoteAgain
		}
		return inner, ""
	}
	for i := 0; i < len(inner); i++ {
		if inner[i] == '"' {
			return "", errQuoteAgain
		}
		if inner[i] != '\\' {
			continue
		}
		if i+1 >= len(inner) {
			return "", errBadEscape
		}
		switch inner[i+1] {
		case '"', '\\', '`', '$':
			return "", errBadEscape
		}
		i++
	}
	return inner, ""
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
