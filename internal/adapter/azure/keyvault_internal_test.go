package azure

import (
	"bytes"
	"encoding/json"
	"testing"
)

// FS-8: unquoteJSON must decode a JSON string straight to bytes without a
// Go-string round trip. These tests exercise its behaviour through the
// public encoding/json API (json.Marshal/json.Encoder), not by asserting
// anything about how the secret is held in memory -- that property is
// structural (no string variable ever holds it), not something a test can
// observe -- so what is checked here is that the hand-written decoder is a
// correct, complete replacement for json.Unmarshal into a string.
func TestUnquoteJSONRoundTrips(t *testing.T) {
	// A PEM-shaped value with the escapes encoding/json actually produces
	// for it: \n for newlines, \\ for a literal backslash, \" for a quote.
	pem := "-----BEGIN CERTIFICATE-----\nMIIB\\nOT+REAL==\n-----END CERTIFICATE-----\nnote: \"quoted\"\n"
	b, err := json.Marshal(pem)
	if err != nil {
		t.Fatal(err)
	}
	got := unquoteJSON(json.RawMessage(b))
	if !bytes.Equal(got, []byte(pem)) {
		t.Fatalf("got %q, want %q", got, pem)
	}
}

func TestUnquoteJSONUnicodeEscapes(t *testing.T) {
	// \u003c/\u0026 etc. (what json.Encoder's SetEscapeHTML(true) produces
	// for '<' and '&'), a plain BMP \u escape, and a hand-written
	// \uD83D\uDE00 surrogate pair for U+1F600 -- the style some JSON
	// encoders use for a character outside the Basic Multilingual Plane
	// (Go's own encoder instead writes such a character as raw UTF-8, so
	// this has to be constructed by hand to exercise the decode path at
	// all).
	raw := json.RawMessage(`"a\u003cb\u003ec\u0026d\u00e9e\uD83D\uDE00f"`)
	want := "a<b>c&d\u00e9e\U0001F600f"
	got := unquoteJSON(raw)
	if !bytes.Equal(got, []byte(want)) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestUnquoteJSONRejectsInvalid(t *testing.T) {
	for _, raw := range []string{
		`123`,                  // not a string
		`null`,                 // not a string
		`{"a":1}`,              // not a string
		`"unterminated`,        // missing closing quote
		`"bad escape \x"`,      // not a JSON escape
		`"trailing \`,          // lone trailing backslash, no closing quote either
		`"bad unicode \uZZZZ"`, // not hex
		`"truncated \u12"`,     // short \u escape
	} {
		if got := unquoteJSON(json.RawMessage(raw)); got != nil {
			t.Errorf("%s: got %q, want nil", raw, got)
		}
	}
}
