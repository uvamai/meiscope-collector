package identity

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/testpki"
)

// FuzzCheck checks the enrolled-identity validator (the certificate chain,
// the pinned CA bundle and the scope-signing keys read back from
// identity.pem / ca.pem / scope-keys.json) for panics on hostile PEM.
func FuzzCheck(f *testing.F) {
	ca := testpki.NewRoot(f, "fuzz-ca", time.Now())
	chain := testpki.PEM(ca.Cert)
	scopeKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	f.Add([]byte(chain), []byte(chain))
	f.Add([]byte{}, []byte{})
	f.Add([]byte(chain), []byte("not a ca bundle"))
	f.Add([]byte("not pem"), []byte(chain))

	f.Fuzz(func(t *testing.T, chainB, caB []byte) {
		if len(chainB) > 1<<20 || len(caB) > 1<<20 {
			t.Skip()
		}
		cred := Credentials{
			CollectorID:      "c1",
			CertificateChain: string(chainB),
			CABundle:         string(caB),
			ScopeSigningKeys: []ScopeSigningKey{{KeyID: "k1", PublicKey: scopeKey}},
		}
		_, _ = check(ca.Key, cred)
	})
}
