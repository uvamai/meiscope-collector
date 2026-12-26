package scope

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

// FuzzVerifyPayload checks the scope decoder and validator (the JSON payload
// of a signed scope) for panics. Each input is signed with a fixed key so the
// signature check passes and every payload reaches the decode-and-validate
// path.
func FuzzVerifyPayload(f *testing.F) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	valid := []byte(`{"id":"s1","tenant_id":"t1","version":1,"targets":[{"host":"example.com","port":443}],"scan_policy":{"rate_per_24":1,"burst":1},"authorisation":{"by":"admin","at":"2026-01-01T00:00:00Z","document":"d"},"not_before":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z"}`)
	f.Add(valid)
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`[]`))

	f.Fuzz(func(t *testing.T, payload []byte) {
		if len(payload) > 1<<20 {
			t.Skip()
		}
		sig := ed25519.Sign(priv, payload)
		sc, err := Verify(Signed{Payload: payload, Signature: sig}, pub, now)
		if err != nil {
			return
		}
		if sc == nil {
			t.Fatal("Verify returned a nil scope with a nil error")
		}
		// The limits validate() enforces must hold for an accepted scope.
		if len(sc.Targets) > MaxTargets {
			t.Fatalf("accepted scope has %d targets", len(sc.Targets))
		}
	})
}
