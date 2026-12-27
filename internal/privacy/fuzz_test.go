package privacy

import (
	"encoding/json"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/submit"
)

// FuzzApply reads any observation in JSON. What Apply returns always passes
// Check, stays the same when it is applied again, and is counted.
func FuzzApply(f *testing.F) {
	for _, o := range []submit.Observation{probe(), ctEntry(), store(), file()} {
		b, err := json.Marshal(o)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
		o.Target.Host = hashedA
		b, _ = json.Marshal(o)
		f.Add(b)
	}
	p := masked(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		var o submit.Observation
		if json.Unmarshal(b, &o) != nil {
			return
		}
		out, n := apply(t, p, o)
		total := len(out)
		for _, r := range Reasons() {
			total += n.Dropped[r]
		}
		if total != 1 || len(n.Dropped) != 1-len(out) {
			t.Fatalf("%d out, %v", len(out), n)
		}
	})
}

// FuzzParseKey: whatever is accepted is the only spelling of a usable key.
func FuzzParseKey(f *testing.F) {
	for _, s := range []string{exampleText, publicText, zerosText, onesText, "", KeyPrefix} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		k, err := ParseKey(s)
		if err != nil {
			if k.Valid() {
				t.Fatal("a key with an error")
			}
			return
		}
		if b := [keyBytes]byte(k.bytes()); k.Text() != s || weakKey(&b) {
			t.Fatalf("%q was accepted", s)
		}
	})
}
