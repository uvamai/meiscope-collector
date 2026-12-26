package ct

import (
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/testpki"
)

// FuzzParseCert checks the lenient CT certificate parser (certificate-
// transparency-go's x509) for panics; CT holds certificates that crypto/x509
// rejects, so this path must never blow up on hostile DER.
func FuzzParseCert(f *testing.F) {
	ca := testpki.NewRoot(f, "fuzz-ca", time.Now())
	f.Add(ca.Cert.Raw)
	f.Add([]byte{})
	f.Add([]byte{0x30, 0x03, 0x01, 0x01, 0xff})
	f.Add([]byte("not a certificate"))

	f.Fuzz(func(t *testing.T, der []byte) {
		if len(der) > 1<<20 {
			t.Skip()
		}
		pc, err := parseCert(der)
		if err != nil {
			return
		}
		if pc.serial != "" {
			if _, ok := new(big.Int).SetString(pc.serial, 16); !ok {
				t.Fatalf("serial is not lowercase hex: %q", pc.serial)
			}
		}
		_ = fingerprint(der) // must not panic
	})
}

// FuzzState checks LoadState with hostile state files: no panic, and an
// accepted file never leaves a nil map, because the poller writes into them.
func FuzzState(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"certspotter_after":{"x":"y"},"log_next":{"a":1},"seen":{"k":"2026-01-01T00:00:00Z"},"seen_serials":{"s":"2026-01-01T00:00:00Z"}}`))
	f.Add([]byte(`{"seen":null}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`[]`))

	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		path := filepath.Join(t.TempDir(), "state.json")
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		st, err := LoadState(path)
		if err != nil {
			return
		}
		if st.CertSpotterAfter == nil || st.LogNext == nil || st.Seen == nil || st.SeenSerials == nil {
			t.Fatal("an accepted state file left a nil map")
		}
	})
}
