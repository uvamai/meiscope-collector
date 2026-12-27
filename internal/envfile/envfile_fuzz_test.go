package envfile

import (
	"bytes"
	"strings"
	"testing"
)

// FuzzParse checks Parse for panics and for drift between its promises and its
// output: a value it returns is always part of the input, and an error it
// returns never carries text of the input except the known name.
func FuzzParse(f *testing.F) {
	seeds := []string{
		"",
		"KEY=value",
		"KEY=value\n",
		"KEY=value\r\n",
		"\xEF\xBB\xBFKEY=value\n",
		"# comment\nKEY=value\n",
		`KEY="quoted"` + "\n",
		"KEY='single'\n",
		"KEY=value\nKEY=value\n",
		"OTHER=value\n",
		"KEY",
		"=value",
		"KEY=value\x00\n",
		`KEY="unclosed` + "\n",
		"KEY=a\nKEY=b\nKEY=c\n",
		"KEY=value\r\nKEY=value\r\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		known := func(name string) bool { return name == "KEY" }
		got, err := Parse(bytes.NewReader(in), known)
		if err != nil {
			if !validError(err.Error()) {
				t.Fatalf("error %q leaks input %q", err.Error(), in)
			}
			return
		}
		for k, v := range got {
			if !bytes.Contains(in, []byte(k)) {
				t.Fatalf("key %q is not in the input %q", k, in)
			}
			if !bytes.Contains(in, []byte(v)) {
				t.Fatalf("value %q is not in the input %q", v, in)
			}
		}
	})
}

// errMessages is every fixed error message Parse can produce.
var errMessages = []string{
	errFileTooLarge, errLineTooLong, errInvalidUTF8, errNoSeparator,
	errEmptyName, errNameControl, errUnknownName, errValueControl,
	errSetTwice, errTooMany, errUnclosedQ, errBackslash, errQuoteAgain,
	errBadEscape, errCarriageReturn, errCommentBackslash,
}

// validError reports whether msg is one of the parser's own messages: the
// line number, optionally the known name "KEY", and a fixed message. Nothing
// else from the input may appear.
func validError(msg string) bool {
	if msg == errFileTooLarge {
		return true
	}
	if !strings.HasPrefix(msg, "line ") {
		return false
	}
	rest := strings.TrimPrefix(msg, "line ")
	colon := strings.IndexByte(rest, ':')
	if colon < 0 {
		return false
	}
	num := rest[:colon]
	if num == "" {
		return false
	}
	for i := 0; i < len(num); i++ {
		if num[i] < '0' || num[i] > '9' {
			return false
		}
	}
	body := strings.TrimPrefix(rest[colon+1:], " ")
	body = strings.TrimPrefix(body, "KEY: ")
	for _, m := range errMessages {
		if body == m {
			return true
		}
	}
	return false
}
