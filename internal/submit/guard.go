package submit

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
)

// ErrPrivateKeyMaterial refuses an observation that carries PEM private-key
// armour in any field. Private keys never leave the host; no observation
// field may hold one, so this is a last check before anything is encoded
// for the core or written to the local buffer. The error never includes the
// offending text.
var ErrPrivateKeyMaterial = errors.New("observation carries private-key material (a PEM PRIVATE KEY block); it is not sent or buffered")

// ErrBadOrigin is returned for an observation whose origin is not "search", or
// is "search" on anything but a probe of a host_port_sni target. The core
// rejects such an observation; the collector does not send or buffer it.
var ErrBadOrigin = errors.New("observation carries an origin the contract does not allow; it is not sent or buffered")

// privateKeyArmour matches the PEM header of any private key: PKCS#8
// ("PRIVATE KEY", "ENCRYPTED PRIVATE KEY"), PKCS#1 and SEC 1 ("RSA", "EC",
// "DSA") and OpenSSH ("OPENSSH PRIVATE KEY").
var privateKeyArmour = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)

// containsPrivateKey reports whether b has PEM private-key armour in it.
// Called both on the JSON encoding of an observation (JSON keeps a string
// field's characters as they are, so armour in a string field survives
// marshalling intact) and directly on raw []byte fields (see
// containsPrivateKeyRaw): JSON base64-encodes those, so they must be
// scanned before marshalling instead.
func containsPrivateKey(b []byte) bool { return privateKeyArmour.Match(b) }

// containsPrivateKeyRaw reports whether o's []byte/[][]byte fields contain
// PEM private-key armour, scanning their raw bytes directly rather than
// through JSON (which would base64-encode them first and hide the armour
// from containsPrivateKey). Observation.ServedChain and CTEntry.LogID are
// the only such fields today (see their doc comments in types.go); a new
// []byte/[][]byte field added to Observation or anything it embeds must be
// added here too.
func containsPrivateKeyRaw(o *Observation) bool {
	for _, der := range o.ServedChain {
		if containsPrivateKey(der) {
			return true
		}
	}
	return o.CTEntry != nil && containsPrivateKey(o.CTEntry.LogID)
}

// badOrigin reports whether o names an origin the contract does not allow.
func badOrigin(o *Observation) bool {
	return o.Origin != "" && (o.Origin != OriginSearch || o.Method != MethodProbe || o.Target.Kind != KindHostPortSNI)
}

// CheckObservations returns an error wrapping ErrPrivateKeyMaterial, naming
// the index of the first offending observation, when any observation has
// PEM private-key armour in one of its fields, and one wrapping ErrBadOrigin
// when an observation names an origin the contract does not allow.
func CheckObservations(obs []Observation) error {
	for i := range obs {
		if badOrigin(&obs[i]) {
			return fmt.Errorf("observation %d: %w", i, ErrBadOrigin)
		}
		b, err := json.Marshal(&obs[i])
		if err != nil {
			return fmt.Errorf("observation %d: %w", i, err)
		}
		if containsPrivateKey(b) || containsPrivateKeyRaw(&obs[i]) {
			return fmt.Errorf("observation %d: %w", i, ErrPrivateKeyMaterial)
		}
	}
	return nil
}
