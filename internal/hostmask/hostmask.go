// Package hostmask defines the keyed hashes that can stand for host names,
// addresses, file paths and store names in an observation. The forms are
// those of the collector contract (Target.host, Target.store, Target.path):
//
//	host, SNI, CT log host   "h1:"  + hash(key, canonical host)
//	host of a store or file  "h1:"  + hash(K2, canonical host)
//	file path                "/p1:" + hash(key, "\x00meiscope-path-v1\x00"  + canonical host + "\x00" + path)
//	part of a store locator  "s1:"  + hash(key, "\x00meiscope-store-v1\x00" + canonical host + "\x00" + part)
//
// hash is HMAC-SHA-256 in RFC 4648 base32, lower case, without padding: 52
// characters. K2 is HMAC-SHA-256(key, "\x00meiscope-adapter-host-v1"), so the
// hash of a machine an adapter reports differs from the hash of a scan target
// of that name. The canonical host is an address in the text form of
// netip.Addr.String (zone kept), else the name in lower case without a
// trailing dot.
//
// A hash hides a bad value from every later check, so each function checks
// its input first. That also keeps the inputs apart: no accepted value holds
// a NUL byte. No error of this package quotes a value.
//
// The package does no input or output and holds no key. testdata/vectors.json
// has the values every implementation must reproduce.
package hostmask

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"
)

// The prefix of each form.
const (
	Prefix      = "h1:"
	PathPrefix  = "/p1:"
	StorePrefix = "s1:"
)

// What is hashed before the value itself.
const (
	adapterHostLabel = "\x00meiscope-adapter-host-v1"
	pathLabel        = "\x00meiscope-path-v1\x00"
	storeLabel       = "\x00meiscope-store-v1\x00"
)

// MinKeyBytes is the length of the shortest key (256 bits).
const MinKeyBytes = 32

// Limits of the contract, in bytes. A store locator must keep to its limit
// before and after hashing.
const (
	maxName  = 253
	maxLabel = 63
	maxZone  = 63
	maxPath  = 4096
	maxStore = 512
)

// The errors of this package. They are fixed texts: a value that was refused
// may be a name.
var (
	ErrShortKey = errors.New("hostmask: the key must be at least 32 bytes")
	ErrBadHost  = errors.New("hostmask: not a host name or IP address")
	ErrBadName  = errors.New("hostmask: not a host name")
	ErrBadPath  = errors.New("hostmask: not a file path of 1 to 4096 printable bytes")
	ErrBadStore = errors.New("hostmask: not a store locator of 1 to 512 printable bytes")
	ErrLongMask = errors.New("hostmask: the hashed store locator is longer than 512 bytes")
)

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// clearStoreParts are the parts of a store locator that stay readable,
// compared without case: platforms, locations, the well-known stores and the
// three SIDs every Windows machine has. Any other part can hold a name.
var clearStoreParts = []string{
	"posix", "system", "windows", "currentuser", "localmachine", "services", "users", "unknown", "defender", "other",
	"personal", "my", "root", "ca", "trust", "trustedpublisher", "trustedpeople", "disallowed", "authroot", "webhosting",
	"remote desktop", "s-1-5-18", "s-1-5-19", "s-1-5-20",
}

// Canonical returns the canonical form of a host name or IP address. It does
// not check its input.
func Canonical(host string) string {
	if a, err := netip.ParseAddr(host); err == nil {
		return a.String()
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// CheckHost refuses what is neither an IP address nor a name CheckName
// accepts. A value that is hashed already is refused too.
func CheckHost(host string) error {
	if a, err := netip.ParseAddr(host); err == nil {
		if validZone(a.Zone()) {
			return nil
		}
		return ErrBadHost
	}
	if CheckName(host) != nil {
		return ErrBadHost
	}
	return nil
}

// CheckName refuses what is not a host name: labels of ASCII letters, digits,
// "-" and "_", at most 63 bytes each and 253 in all, "*" as the first label
// only, one trailing dot at most. It is the check of an SNI and of the host
// of a CT log.
func CheckName(name string) error {
	name = strings.TrimSuffix(name, ".")
	if len(name) > maxName {
		return ErrBadName
	}
	for i, label := range strings.Split(name, ".") {
		if i == 0 && label == "*" {
			continue
		}
		if label == "" || len(label) > maxLabel || label[0] == '-' || label[len(label)-1] == '-' {
			return ErrBadName
		}
		for _, r := range label {
			if !nameRune(r) {
				return ErrBadName
			}
		}
	}
	return nil
}

// validZone accepts no zone, and the name or number of an interface.
func validZone(zone string) bool {
	if len(zone) > maxZone {
		return false
	}
	for _, r := range zone {
		if !nameRune(r) && r != '.' && r != ':' {
			return false
		}
	}
	return true
}

func nameRune(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_'
}

// Hash returns the h1 form of a probed host, an SNI or the host of a CT log.
// An empty SNI has no hash: leave it empty.
func Hash(key []byte, host string) (string, error) {
	if len(key) < MinKeyBytes {
		return "", ErrShortKey
	}
	if err := CheckHost(host); err != nil {
		return "", err
	}
	return hashHost(key, host), nil
}

// HashAdapterHost returns the h1 form of the host of a store or file target.
func HashAdapterHost(key []byte, host string) (string, error) {
	if len(key) < MinKeyBytes {
		return "", ErrShortKey
	}
	if err := CheckHost(host); err != nil {
		return "", err
	}
	return hashHost(adapterKey(key), host), nil
}

// HashPath returns the p1 form of a file path on host, which is the clear
// host. The case of the path counts.
func HashPath(key []byte, host, path string) (string, error) {
	if len(key) < MinKeyBytes {
		return "", ErrShortKey
	}
	if err := CheckHost(host); err != nil {
		return "", err
	}
	if path == "" || len(path) > maxPath || !printable(path) {
		return "", ErrBadPath
	}
	return PathPrefix + sum(key, pathLabel+Canonical(host)+"\x00"+path), nil
}

// MaskStore replaces every part of a slash-separated store locator on host
// that is not a known word by its s1 form. host is the clear host. A part
// that looks like a hash is hashed as any other: beside a clear host it is a
// name somebody chose. Do not mask a locator twice; see StoreMasked.
func MaskStore(key []byte, host, store string) (string, error) {
	if len(key) < MinKeyBytes {
		return "", ErrShortKey
	}
	if store == "" || len(store) > maxStore || !printable(store) {
		return "", ErrBadStore
	}
	parts := strings.Split(store, "/")
	for i, part := range parts {
		if storeWord(part) {
			continue
		}
		if err := CheckHost(host); err != nil {
			return "", err
		}
		parts[i] = StorePrefix + sum(key, storeLabel+Canonical(host)+"\x00"+part)
	}
	masked := strings.Join(parts, "/")
	if len(masked) > maxStore {
		return "", ErrLongMask
	}
	return masked, nil
}

// StoreMasked reports whether every part of a store locator is a known word
// or a hash, and the locator keeps to its limit.
func StoreMasked(store string) bool {
	if len(store) > maxStore {
		return false
	}
	for part := range strings.SplitSeq(store, "/") {
		if !storeWord(part) && !IsForm(StorePrefix, part) {
			return false
		}
	}
	return true
}

func storeWord(part string) bool { return slices.Contains(clearStoreParts, strings.ToLower(part)) }

// IsHashed reports whether s is a hashed host. The form does not show which
// key was used.
func IsHashed(s string) bool { return IsForm(Prefix, s) }

// IsForm reports whether s is prefix followed by one hash in its only
// spelling: the 4 bits after the 256 bits of the hash are zero.
func IsForm(prefix, s string) bool {
	body, ok := strings.CutPrefix(s, prefix)
	if !ok || len(body) != encoding.EncodedLen(sha256.Size) {
		return false
	}
	// Only what encode writes comes back the same: another alphabet, upper
	// case or a set spare bit does not.
	b, err := encoding.DecodeString(strings.ToUpper(body))
	return err == nil && encode(b) == body
}

// adapterKey returns K2.
func adapterKey(key []byte) []byte { return mac(key, adapterHostLabel) }

func hashHost(key []byte, host string) string { return Prefix + sum(key, Canonical(host)) }

func sum(key []byte, text string) string { return encode(mac(key, text)) }

func mac(key []byte, text string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(text))
	return m.Sum(nil)
}

func encode(b []byte) string { return strings.ToLower(encoding.EncodeToString(b)) }

// printable refuses invalid UTF-8 and control characters.
func printable(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}
