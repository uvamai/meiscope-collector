package privacy

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
)

// KeyPrefix begins the text form of a key.
const KeyPrefix = "mck1:"

const (
	keyBytes     = 32
	keyCheck     = 4 // bytes of the checksum in the text form
	keyIDBytes   = 10
	keyTextLabel = "meiscope-key-export-v1\x00"
	keyIDLabel   = "\x00meiscope-key-id-v1" // the NUL keeps it apart from every host name
	redacted     = "[redacted]"
)

// The errors for a key. They are fixed texts and never hold what was given.
var (
	ErrNoKey   = errors.New("privacy: there is no hostname key")
	ErrKeyForm = errors.New("this is not a hostname key as the collector writes it: " + KeyPrefix + " and 58 lower-case characters, with nothing before or after")
	ErrWeakKey = errors.New("the hostname key is not usable")
)

var keyEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// Key is the secret of metadata-only mode: 32 bytes. It comes from NewKey or
// ParseKey only, and Text is the one way to see it: every print, log and
// encoding shows "[redacted]". The zero Key is none.
type Key struct {
	bytes func() []byte // a function, because fmt shows what a pointer leads to for some verbs
}

// NewKey makes a random key.
func NewKey() Key {
	var b [keyBytes]byte
	_, _ = rand.Read(b[:]) // never fails: it ends the program instead
	return holdKey(&b)
}

// ParseKey reads what Text wrote, and nothing else: not a passphrase, a
// shortened or mistyped copy, or another spelling. A key that anybody can
// guess is refused with ErrWeakKey.
func ParseKey(text string) (Key, error) {
	raw, err := keyEncoding.DecodeString(strings.ToUpper(strings.TrimPrefix(text, KeyPrefix)))
	defer clear(raw)
	if err != nil || len(raw) != keyBytes+keyCheck {
		return Key{}, ErrKeyForm
	}
	b := [keyBytes]byte(raw)
	weak := weakKey(&b)
	k := holdKey(&b)
	// Only what Text writes comes back the same. That covers the prefix,
	// the checksum, the case and the spare bits.
	if k.Text() != text {
		return Key{}, ErrKeyForm
	}
	if weak {
		return Key{}, ErrWeakKey
	}
	return k, nil
}

// weakKey finds the keys that somebody could have by accident: one byte
// repeated, as in memory that was never filled, and 0, 1, 2 to 31, the
// published key of the test vectors.
func weakKey(b *[keyBytes]byte) bool {
	same, counting := true, true
	for i, v := range b {
		same = same && v == b[0]
		counting = counting && int(v) == i
	}
	return same || counting
}

// holdKey takes the key out of b, which is zero afterwards. It accepts any
// key, so callers outside the tests check it first.
func holdKey(b *[keyBytes]byte) Key {
	own := *b
	clear(b[:])
	return Key{bytes: func() []byte { return own[:] }}
}

// Valid reports whether there is a key.
func (k Key) Valid() bool { return k.bytes != nil }

// Text returns the key itself in the form ParseKey reads: for the credential
// file and for the customer's backup, never for a message. It is empty for
// the zero Key.
func (k Key) Text() string {
	if !k.Valid() {
		return ""
	}
	h := sha256.New()
	h.Write([]byte(keyTextLabel))
	h.Write(k.bytes())
	b := make([]byte, 0, keyBytes+keyCheck)
	b = append(b, k.bytes()...)
	b = append(b, h.Sum(nil)[:keyCheck]...)
	defer clear(b)
	return KeyPrefix + strings.ToLower(keyEncoding.EncodeToString(b))
}

// ID is a short name of the key that says nothing about it: 16 characters.
// Two collectors with the same ID have the same key. It is empty for the zero
// Key.
func (k Key) ID() string {
	if !k.Valid() {
		return ""
	}
	m := hmac.New(sha256.New, k.bytes())
	m.Write([]byte(keyIDLabel))
	return strings.ToLower(keyEncoding.EncodeToString(m.Sum(nil)[:keyIDBytes]))
}

// Format redacts the key for every verb, also one that does not fit.
func (k Key) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// String redacts the key.
func (k Key) String() string { return redacted }

// GoString redacts the key in %#v.
func (k Key) GoString() string { return redacted }

// LogValue redacts the key in slog records.
func (k Key) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalText redacts the key in JSON and other encodings.
func (k Key) MarshalText() ([]byte, error) { return []byte(redacted), nil }
