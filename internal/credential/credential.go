// Package credential is the collector's only way to obtain a credential
// (CLAUDE.md: credentials come only through the CredentialSource interface
// and are never written to disk in clear text, to logs or to observations).
//
// Release builds have one source: FileSource, an age-encrypted file on the
// collector's own host, written with the "credential" command. The value is
// on disk in that file, encrypted; the file's key is a separate file on the
// same host. The development-only EnvSource exists only in builds with the
// devcredentials tag (env_dev.go).
package credential

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
)

// ErrNotFound means the source holds no credential for the reference. Callers
// that can work without one (the Cert Spotter free tier) treat it as "none".
var ErrNotFound = errors.New("credential not found")

// Source returns the credential for a reference such as "certspotter_api_key".
type Source interface {
	Get(ctx context.Context, ref string) (Secret, error)
}

// Secret holds a credential value. It never prints or logs its value.
//
// The value is behind a pointer because fmt cannot call the methods below on
// a Secret in an unexported field of another type: it prints the parts of
// the Secret instead, which is then an address. It must stay a pointer to a
// string: of a pointer to a struct or a slice fmt can print the content.
type Secret struct{ v *string }

// NewSecret wraps a value.
func NewSecret(v string) Secret { return Secret{v: &v} }

// Reveal returns the value, for the single call that uses it.
func (s Secret) Reveal() string {
	if s.v == nil {
		return ""
	}
	return *s.v
}

// Empty reports whether the secret has no value.
func (s Secret) Empty() bool { return s.Reveal() == "" }

// Format redacts the value for every verb, also one that does not fit.
func (s Secret) Format(f fmt.State, verb rune) {
	out := s.String()
	if verb == 'v' && f.Flag('#') {
		out = s.GoString()
	}
	_, _ = io.WriteString(f, out)
}

// String redacts the value.
func (s Secret) String() string { return "[redacted]" }

// GoString redacts the value in %#v.
func (s Secret) GoString() string { return "credential.Secret{[redacted]}" }

// LogValue redacts the value in slog records.
func (s Secret) LogValue() slog.Value { return slog.StringValue("[redacted]") }

// MarshalText redacts the value so it cannot leak into JSON or YAML.
func (s Secret) MarshalText() ([]byte, error) { return []byte("[redacted]"), nil }

var refPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// None is a source that holds no credentials.
type None struct{}

// Get always returns ErrNotFound.
func (None) Get(context.Context, string) (Secret, error) { return Secret{}, ErrNotFound }
