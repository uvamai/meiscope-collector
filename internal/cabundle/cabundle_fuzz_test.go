package cabundle_test

import (
	"encoding/pem"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/cabundle"
	"github.com/uvamai/meiscope-collector/internal/testpki"
)

// maxInput bounds the input the parser is asked to chew on: cabundle.Parse
// is linear in its input, and a cap keeps a fuzz run from feeding it an
// arbitrarily large blob.
const maxInput = 1 << 20

// FuzzParse checks the CA-bundle parser (PEM CERTIFICATE blocks, each a CA
// certificate, nothing else) for panics and for over-counting.
func FuzzParse(f *testing.F) {
	ca := testpki.NewRoot(f, "fuzz-ca", time.Now())
	// A valid bundle: the real one built into the package, and a test one.
	f.Add(cabundle.PEM())
	f.Add([]byte(testpki.PEM(ca.Cert)))
	// Broken examples.
	f.Add([]byte{})
	f.Add([]byte("not a pem block"))
	f.Add([]byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"))
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nnot der\n-----END CERTIFICATE-----\n"))

	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > maxInput {
			t.Skip()
		}
		certs, err := cabundle.Parse(b)
		if err != nil {
			return
		}
		// Each returned certificate came from its own CERTIFICATE block, so
		// Parse can never report more certificates than the input holds.
		if n := certBlocks(b); len(certs) > n {
			t.Fatalf("Parse returned %d certificates from %d CERTIFICATE blocks", len(certs), n)
		}
	})
}

func certBlocks(b []byte) int {
	n := 0
	rest := b
	for {
		blk, r := pem.Decode(rest)
		if blk == nil {
			return n
		}
		if blk.Type == "CERTIFICATE" {
			n++
		}
		rest = r
	}
}
