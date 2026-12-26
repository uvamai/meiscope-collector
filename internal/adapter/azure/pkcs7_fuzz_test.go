package azure

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/testpki"
)

// FuzzPKCS7Certificates checks the degenerate certs-only PKCS#7 parser
// (ASN.1) for panics and for growing the input.
func FuzzPKCS7Certificates(f *testing.F) {
	ca := testpki.NewRoot(f, "fuzz-ca", time.Now())
	f.Add(testpki.PKCS7(f, ca.Cert))
	f.Add([]byte{})
	f.Add([]byte{0x30, 0x00})
	f.Add([]byte("not pkcs7"))

	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		certs, err := pkcs7Certificates(b)
		if err != nil {
			return
		}
		// Each certificate's bytes are a slice of the input, so the total
		// returned can never exceed the input; a runaway parse would.
		total := 0
		for _, c := range certs {
			total += len(c)
		}
		if total > len(b) {
			t.Fatalf("pkcs7Certificates returned %d bytes from a %d-byte input", total, len(b))
		}
	})
}

// FuzzUnquoteJSON checks the hand-written JSON-string decoder used for
// Key Vault secret values (which may hold a PEM with a private key). A
// hand-written decoder is exactly where a panic or runaway could hide.
func FuzzUnquoteJSON(f *testing.F) {
	f.Add([]byte(`"hello"`))
	f.Add([]byte(`"a\nb\u0041\ud83d\ude00"`))
	f.Add([]byte(`""`))
	f.Add([]byte(``))
	f.Add([]byte(`not a string`))
	f.Add([]byte(`"trailing backslash\`))
	f.Add([]byte(`"bad \u escape"`))

	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		out := unquoteJSON(json.RawMessage(b))
		// Every escape collapses two or more input bytes into fewer output
		// bytes, so a decoded string never outgrows its input.
		if len(out) > len(b) {
			t.Fatalf("unquoteJSON grew %d bytes to %d", len(b), len(out))
		}
	})
}
