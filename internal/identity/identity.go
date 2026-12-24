// Package identity keeps the collector's enrolled identity on this host: its
// private key and client certificate (mTLS to the core), the core's CA
// bundle pinned at enrolment, and the scope-signing keys pinned for scope
// verification.
//
// The private key is generated here and never leaves the host: only a CSR
// is sent to the core. The key and its certificate chain are kept together
// in one file (identity.pem, mode 0600) that is replaced with a single
// rename, so a crash during renewal can never leave a key that does not
// match its certificate. The state directory is mode 0700.
package identity

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Files in the state directory.
const (
	identityFile  = "identity.pem"    // PRIVATE KEY + CERTIFICATE chain, 0600
	caFile        = "ca.pem"          // the core's CA bundle, pinned
	scopeKeysFile = "scope-keys.json" // the pinned scope-signing keys
	metaFile      = "identity.json"   // collector id and core URL
)

// identityNames are the files Save and Replace write, in that order:
// identity.pem last, because its rename makes the new key and certificate
// current together. Reload in another process takes the four files as soon as
// it sees a later certificate, and only then: a file written after
// identity.pem could be missed, and a scope-signing key that the core has
// retired would stay trusted (Sentinel C44-E1 on collector #44).
var identityNames = []string{caFile, scopeKeysFile, metaFile, identityFile}

// DefaultDir is the state directory when MEISCOPE_STATE_DIR is unset.
const DefaultDir = "/var/lib/meiscope-collector"

var keyIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ScopeSigningKey is one pinned scope-signing key (schema ScopeSigningKey).
// The JSON shape is also that of MEISCOPE_SCOPE_KEYS.
type ScopeSigningKey struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
}

// Credentials is the core's answer to POST /enrol and POST /certificate
// (schema CollectorCredentials).
type Credentials struct {
	CollectorID      string            `json:"collector_id"`
	CertificateChain string            `json:"certificate_chain"`
	CABundle         string            `json:"ca_bundle"`
	ScopeSigningKeys []ScopeSigningKey `json:"scope_signing_keys"`
	NotAfter         time.Time         `json:"not_after"`
}

type meta struct {
	CollectorID string `json:"collector_id"`
	CoreURL     string `json:"core_url"`
}

// NewKey generates the collector's key pair (ECDSA P-256).
func NewKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// CSR returns a PEM certificate signing request signed by key that asks for
// nothing: an empty subject, no subject alternative names, no extensions and
// no attributes. The core decides the certificate's contents.
func CSR(key crypto.Signer) (string, error) {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return "", fmt.Errorf("create CSR: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

// Store is an enrolled identity, loaded from or saved to its directory.
// It is safe for concurrent use; Replace swaps in a renewed certificate.
type Store struct {
	dir string

	// replaceMu makes Replace one critical section: the pinned keys it
	// checks against are the ones current when it writes, and the files on
	// disk and the identity in memory come from the same call.
	replaceMu sync.Mutex

	mu    sync.RWMutex
	gen   uint64
	id    string
	core  string
	cert  *tls.Certificate
	roots *x509.CertPool
	keys  []ScopeSigningKey
}

// parsed is the checked content of a set of credentials.
type parsed struct {
	cert  *tls.Certificate
	roots *x509.CertPool
}

// check validates cred against key: a non-empty certificate chain whose leaf
// carries key's public key, a CA bundle with at least one certificate, and
// one or two well-formed scope-signing keys.
func check(key crypto.Signer, cred Credentials) (parsed, error) {
	if cred.CollectorID == "" {
		return parsed{}, errors.New("credentials: collector_id is empty")
	}
	var chain [][]byte
	rest := []byte(cred.CertificateChain)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return parsed{}, fmt.Errorf("credentials: certificate_chain holds a %q block", b.Type)
		}
		chain = append(chain, b.Bytes)
	}
	if len(chain) == 0 {
		return parsed{}, errors.New("credentials: certificate_chain holds no certificate")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return parsed{}, fmt.Errorf("credentials: leaf certificate: %w", err)
	}
	pub, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(key.Public()) {
		return parsed{}, errors.New("credentials: the certificate is not for this collector's key")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(cred.CABundle)) {
		return parsed{}, errors.New("credentials: ca_bundle holds no certificate")
	}
	if n := len(cred.ScopeSigningKeys); n < 1 || n > 2 {
		return parsed{}, fmt.Errorf("credentials: %d scope-signing keys, want 1 or 2", n)
	}
	for _, k := range cred.ScopeSigningKeys {
		if !keyIDPattern.MatchString(k.KeyID) {
			return parsed{}, fmt.Errorf("credentials: malformed scope-signing key id %q", k.KeyID)
		}
		raw, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err != nil || len(raw) != 32 {
			return parsed{}, fmt.Errorf("credentials: scope-signing key %q is not a 32-byte Ed25519 key", k.KeyID)
		}
	}
	return parsed{
		cert:  &tls.Certificate{Certificate: chain, PrivateKey: key, Leaf: leaf},
		roots: roots,
	}, nil
}

// Exists reports whether dir holds an identity. Only a missing identity file
// means "not enrolled" (false, nil). Any other failure to look, such as a
// state directory this user may not read or a path through a regular file
// (ENOTDIR on Unix), is an error: an enrolled host must never be taken for
// one that is not enrolled. Windows reports a path through a regular file as
// "not found", so there it reads as no identity.
func Exists(dir string) (bool, error) {
	_, err := os.Stat(filepath.Join(dir, identityFile))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return false, fmt.Errorf("state directory %s: the identity could not be read: %w (run as the service user or root, or check MEISCOPE_STATE_DIR)", dir, err)
}

// Save checks cred against key and writes the identity into dir, creating
// dir (0700) if needed. core is the core URL the collector enrolled with.
func Save(dir, core string, key crypto.Signer, cred Credentials) (*Store, error) {
	p, err := check(key, cred)
	if err != nil {
		return nil, err
	}
	root, own, err := openStateDir(dir, nil)
	if err != nil {
		return nil, fmt.Errorf("state directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	s := &Store{dir: dir}
	if err := s.write(root, core, key, cred, p, own); err != nil {
		return nil, err
	}
	return s, nil
}

// openStateDir opens dir for writing an identity into it: it creates dir
// (0700) if needed and makes it owner-only. vet, when not nil, can refuse the
// opened directory before its mode is changed. It also returns the user the
// files are given to, nil when they stay with the caller. The caller closes
// the handle.
func openStateDir(dir string, vet func(*os.Root) error) (*os.Root, *owner, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	// One handle on the directory for everything that follows: the owner is
	// read from it and every file is created, handed over and renamed through
	// it. A directory that another user swaps for a link after this point is
	// not followed: root keeps writing into the directory it opened, for the
	// owner it read there (Sentinel P40-4 on collector #40). dir itself may
	// be a link: systemd makes it one for a dynamic user's state directory.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, err
	}
	opened(root)
	if vet != nil {
		if err := vet(root); err != nil {
			_ = root.Close()
			return nil, nil, err
		}
	}
	if err := ownerOnly(root); err != nil { // a directory needs x; 0700 is owner-only
		_ = root.Close()
		return nil, nil, err
	}
	// Root enrolling into a directory another user owns (the packaged
	// service's user) gives the files to that user as it writes them.
	own, err := handOver(root)
	if err != nil {
		_ = root.Close()
		return nil, nil, err
	}
	return root, own, nil
}

// probePrefix starts the name of the file CheckHandOver writes.
const probePrefix = ".enrol-check-"

// probeSize is more than the identity files take together.
const probeSize = 32 << 10

// CheckHandOver reports whether Save could keep an identity in dir, before
// the caller spends anything on it (an enrolment code; Sentinel P40-10 on
// collector #40, C44-4). It prepares dir as Save does (created if missing,
// mode 0700), then writes one file of zeros there with the steps Save uses,
// the hand-over to the directory's owner included, and removes it. It is a
// check, not a guarantee: Save takes every step again.
//
// Making a directory owner-only locks everybody else out of it, so one that
// seems to be shared is refused first and left as it is (notShared), and so
// is one with a directory in place of an identity file (noneInTheWay). An
// empty shared directory without the sticky bit is not recognised. ours names what the collector may already keep in dir besides the identity.
// Save has no such check: a renewal must go on working in a directory that
// is in use already.
func CheckHandOver(dir string, ours ...string) error {
	root, own, err := openStateDir(dir, func(r *os.Root) error {
		if err := notShared(r, ours); err != nil {
			return err
		}
		return noneInTheWay(r)
	})
	if errors.Is(err, errInTheWay) {
		return fmt.Errorf("the state directory %s holds %w, where enrol writes a file: move it away. The enrolment code was not used", dir, err)
	}
	if errors.Is(err, errShared) {
		return fmt.Errorf("the state directory %s %w. enrol would close it to every other user. Set MEISCOPE_STATE_DIR to a directory that only the collector uses; if this one is, run chmod 700 on it first. The enrolment code was not used", dir, err)
	}
	if err != nil {
		return cannotKeep(dir, err)
	}
	defer func() { _ = root.Close() }()
	name := probePrefix + rand.Text()
	if err := writeAtomic(root, name, make([]byte, probeSize), 0o600, own); err != nil {
		if errors.Is(err, errHandOver) {
			return fmt.Errorf("state directory %s belongs to another user, and the identity files cannot be given to that user (%w): run enrol as root with the CAP_CHOWN capability, or as the directory's owner. The enrolment code was not used", dir, err)
		}
		return cannotKeep(dir, err)
	}
	if err := root.Remove(name); err != nil {
		return cannotKeep(dir, err)
	}
	return nil
}

// errInTheWay marks a directory that has the name of an identity file.
var errInTheWay = errors.New("a directory named")

// noneInTheWay refuses a state directory in which one of the identity files
// could not get its name: a file cannot be renamed over a directory. It
// replaces anything else, a link included.
func noneInTheWay(root *os.Root) error {
	for _, n := range identityNames {
		st, err := root.Lstat(n)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return err
		case st.IsDir():
			return fmt.Errorf("%w %s", errInTheWay, n)
		}
	}
	return nil
}

// errShared marks a directory that enrol does not take for the collector's.
var errShared = errors.New("seems to be used by others too")

// notShared refuses a directory that other programs seem to use, such as
// /tmp or /var/lib: one with the sticky bit, or one that is not owner-only
// yet and holds an entry that is neither the collector's (the identity
// files, ours, a probe of CheckHandOver, and temporary files of any of them)
// nor lost+found, which a new file system has.
func notShared(root *os.Root, ours []string) error {
	if runtime.GOOS == "windows" {
		return nil // no mode bits: nothing is made owner-only there
	}
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return usedByOthers(d, ours)
}

// openDir is what usedByOthers asks an open directory.
type openDir interface {
	Stat() (fs.FileInfo, error)
	Readdirnames(n int) ([]string, error)
}

// usedByOthers does the work of notShared. A directory it cannot read to the
// end is an error: what it did not see may belong to others.
func usedByOthers(d openDir, ours []string) error {
	st, err := d.Stat()
	if err != nil {
		return err
	}
	if st.Mode()&fs.ModeSticky != 0 {
		return fmt.Errorf("%w (its mode is %v, with the sticky bit)", errShared, st.Mode())
	}
	if st.Mode().Perm() == 0o700 {
		return nil
	}
	names, err := d.Readdirnames(-1)
	if err != nil {
		return err
	}
	known := append([]string{"lost+found"}, identityNames...)
	known = append(known, ours...)
	for _, n := range names {
		if !slices.ContainsFunc(known, func(k string) bool {
			return n == k || strings.HasPrefix(n, "."+k+".") || strings.HasPrefix(n, "."+k+"-")
		}) && !strings.HasPrefix(n, probePrefix) && !strings.HasPrefix(n, "."+probePrefix) {
			return fmt.Errorf("%w (its mode is %v and it holds %q)", errShared, st.Mode(), n)
		}
	}
	return nil
}

func cannotKeep(dir string, err error) error {
	return fmt.Errorf("the identity cannot be kept in the state directory %s (%w): run enrol as root, or as the user that owns the directory, and check that it is writable and has mode 0700. The enrolment code was not used", dir, err)
}

// errHandOver marks a file that could not be given to the owner of the
// state directory.
var errHandOver = errors.New("hand it to the owner")

// write persists cred in the directory root refers to and swaps it into
// memory. The CA bundle, the scope
// keys and the metadata are written before identity.pem, whose rename makes
// the new key and certificate current together. own, when not nil, is given
// each file (Save as root); a renewal passes nil and the files stay with the
// service's user.
func (s *Store) write(root *os.Root, core string, key crypto.Signer, cred Credentials, p parsed, own *owner) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("encode private key: %w", err)
	}
	idPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	for _, c := range p.cert.Certificate {
		idPEM = append(idPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c})...)
	}
	keys, err := json.MarshalIndent(cred.ScopeSigningKeys, "", "  ")
	if err != nil {
		return err
	}
	m, err := json.MarshalIndent(meta{CollectorID: cred.CollectorID, CoreURL: core}, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFiles(root, map[string][]byte{
		caFile:        []byte(cred.CABundle),
		scopeKeysFile: append(keys, '\n'),
		metaFile:      append(m, '\n'),
		identityFile:  idPEM,
	}, own); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gen++
	s.id, s.core = cred.CollectorID, core
	s.cert, s.roots = p.cert, p.roots
	s.keys = append([]ScopeSigningKey(nil), cred.ScopeSigningKeys...)
	return nil
}

// writeFiles writes the identity files, data by name, in the order of
// identityNames. A name without content is an error, and then no file is
// written: an empty file must never replace a good one.
func writeFiles(root *os.Root, data map[string][]byte, own *owner) error {
	for _, name := range identityNames {
		if len(data[name]) == 0 {
			return fmt.Errorf("write %s: no content for it; nothing was written", name)
		}
	}
	for _, name := range identityNames {
		// Owner-only: Load refuses files other users can change.
		if err := writeAtomic(root, name, data[name], 0o600, own); err != nil {
			return err
		}
	}
	return nil
}

// writeAtomic writes data to name in the directory root refers to, through
// a temporary file and a rename. Every step goes through root, never through
// a path: the directory is the one that was opened, whatever its name points
// at by now.
//
// When own is not nil the temporary file is given to that user through its
// open descriptor before the rename. The file is opened with
// O_CREATE|O_EXCL, so it is one this process created: a file or link that
// the directory's owner put under that name beforehand makes the open fail
// (and another name is tried), and one swapped in afterwards is not what the
// descriptor refers to. Nothing is ever chowned by name, and the rename
// replaces whatever is under the final name (a planted link included)
// without touching its target.
func writeAtomic(root *os.Root, name string, data []byte, perm fs.FileMode, own *owner) error {
	f, tmp, err := createTemp(root, "."+name+".")
	if err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = root.Remove(tmp)
		}
	}()
	if err := f.Chmod(perm); err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	if err := own.take(f); err != nil {
		return fmt.Errorf("write %s: %w of %s: %w", name, errHandOver, root.Name(), err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	if err := renameIn(root, tmp, name); err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	ok = true
	return nil
}

// renameIn gives a finished temporary file its final name. It is a variable
// so that a test can look at the file at the moment it gets that name.
var renameIn = (*os.Root).Rename

// handOver is handOverTo. It is a variable so that a test can have it fail.
var handOver = handOverTo

// opened is called by Save with the directory handle right after it is
// opened, before anything is read from or written through it. It does
// nothing; a test sets it to swap the directory's path at that moment.
var opened = func(*os.Root) {}

// createTemp creates a new file in root whose name is prefix and a random
// suffix, as os.CreateTemp does in a directory named by path.
func createTemp(root *os.Root, prefix string) (*os.File, string, error) {
	for range 100 {
		name := prefix + rand.Text()
		f, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		return f, name, err
	}
	return nil, "", fmt.Errorf("no free temporary name: %w", fs.ErrExist)
}

// Load reads the identity in dir. On systems with POSIX permissions it
// refuses an identity.pem that other users can read or write, and a state
// directory, ca.pem, scope-keys.json or identity.json that other users can
// write or that another non-root user owns (checkPerm): each of them decides
// whom the collector trusts.
func Load(dir string) (*Store, error) {
	idPath := filepath.Join(dir, identityFile)
	st, err := os.Stat(idPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("not enrolled: no %s in %s (run meiscope-collector enrol)", identityFile, dir)
		}
		return nil, err
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&denyOthersAny != 0 {
		return nil, fmt.Errorf("%s is accessible by other users (mode %v); it must be 0600", idPath, st.Mode().Perm())
	}
	if err := checkPerm(idPath, denyOthersAny); err != nil {
		return nil, err
	}
	if err := checkPerm(dir, denyOthersWrite); err != nil {
		return nil, err
	}
	for _, name := range []string{caFile, scopeKeysFile, metaFile} {
		if err := checkPerm(filepath.Join(dir, name), denyOthersWrite); err != nil {
			return nil, err
		}
	}
	// identity.pem is read before the three files that go with it, as it is
	// written after them (identityNames): a renewal saved meanwhile gives the
	// old certificate, which Reload does not take, never the new one with an
	// old file.
	raw, err := os.ReadFile(filepath.Clean(idPath))
	if err != nil {
		return nil, err
	}
	var key crypto.Signer
	var chain []byte
	rest := raw
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		switch b.Type {
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
			if err != nil {
				return nil, fmt.Errorf("%s: private key: %w", identityFile, err)
			}
			signer, ok := k.(crypto.Signer)
			if !ok {
				return nil, fmt.Errorf("%s: unsupported private key type", identityFile)
			}
			key = signer
		case "CERTIFICATE":
			chain = append(chain, pem.EncodeToMemory(b)...)
		default:
			return nil, fmt.Errorf("%s: unexpected %q block", identityFile, b.Type)
		}
	}
	if key == nil {
		return nil, fmt.Errorf("%s holds no private key", identityFile)
	}
	ca, err := os.ReadFile(filepath.Clean(filepath.Join(dir, caFile)))
	if err != nil {
		return nil, err
	}
	var keys []ScopeSigningKey
	if err := readJSON(filepath.Join(dir, scopeKeysFile), &keys); err != nil {
		return nil, err
	}
	var m meta
	if err := readJSON(filepath.Join(dir, metaFile), &m); err != nil {
		return nil, err
	}
	cred := Credentials{CollectorID: m.CollectorID, CertificateChain: string(chain), CABundle: string(ca), ScopeSigningKeys: keys}
	p, err := check(key, cred)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	return &Store{
		dir: dir, gen: 1, id: m.CollectorID, core: m.CoreURL,
		cert: p.cert, roots: p.roots, keys: keys,
	}, nil
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return nil
}

// ErrScopeKeysChanged is returned by Replace when renewed credentials name
// a scope-signing key that is not pinned now. Nothing is written: the
// current identity stays as it was.
var ErrScopeKeysChanged = errors.New("the renewal names scope-signing keys that are not pinned; the certificate was not renewed and the current identity is kept. Scope-signing keys are pinned at enrolment and a renewal may only drop one, never add or replace one: if the core really rotated its keys, enrol this collector again (docs/install.md)")

// Replace checks and saves renewed credentials for key and makes them
// current. The core URL is kept. The scope-signing keys must equal the
// pinned set or be a subset of it (the core may retire a key, never add
// one): a renewal is authenticated only by TLS to the core, so it must not
// be able to re-pin the keys that scopes are verified with.
func (s *Store) Replace(key crypto.Signer, cred Credentials) error {
	p, err := check(key, cred)
	if err != nil {
		return err
	}
	s.replaceMu.Lock()
	defer s.replaceMu.Unlock()
	if cred.CollectorID != s.CollectorID() {
		return fmt.Errorf("credentials: renewed for collector %s, this collector is %s", cred.CollectorID, s.CollectorID())
	}
	if err := keysPinned(cred.ScopeSigningKeys, s.ScopeKeys()); err != nil {
		return err
	}
	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return fmt.Errorf("state directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	return s.write(root, s.CoreURL(), key, cred, p, nil)
}

// Reload reads the identity in the store's directory again and makes it
// current when it is a renewal of the one in use: the same collector and
// core, and a certificate issued later. It reports whether it did. A
// standalone command, which loads the identity once, uses it to pick up a
// renewal saved by the service since then.
func (s *Store) Reload() (bool, error) {
	n, err := Load(s.dir)
	if err != nil {
		return false, err
	}
	s.replaceMu.Lock()
	defer s.replaceMu.Unlock()
	if n.CollectorID() != s.CollectorID() || n.CoreURL() != s.CoreURL() || !n.NotBefore().After(s.NotBefore()) {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gen++
	s.cert, s.roots, s.keys = n.cert, n.roots, n.keys
	return true, nil
}

// keysPinned reports ErrScopeKeysChanged, naming the key ids (never key
// material), unless every key in got has the key id and public key of a key
// in pinned.
func keysPinned(got, pinned []ScopeSigningKey) error {
	var unknown []string
	for _, g := range got {
		gk, gerr := base64.StdEncoding.DecodeString(g.PublicKey)
		ok := false
		for _, p := range pinned {
			pk, perr := base64.StdEncoding.DecodeString(p.PublicKey)
			if gerr == nil && perr == nil && g.KeyID == p.KeyID && bytes.Equal(gk, pk) {
				ok = true
				break
			}
		}
		if !ok {
			unknown = append(unknown, strconv.Quote(g.KeyID))
		}
	}
	if len(unknown) > 0 {
		ids := make([]string, 0, len(pinned))
		for _, p := range pinned {
			ids = append(ids, strconv.Quote(p.KeyID))
		}
		return fmt.Errorf("%w (not pinned: %s; pinned: %s)", ErrScopeKeysChanged, strings.Join(unknown, ", "), strings.Join(ids, ", "))
	}
	return nil
}

// CollectorID is the collector's id at the core.
func (s *Store) CollectorID() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.id
}

// Dir is the state directory the identity is kept in.
func (s *Store) Dir() string { return s.dir }

// CoreURL is the core URL the collector enrolled with.
func (s *Store) CoreURL() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.core
}

// NotBefore and NotAfter are the current certificate's validity.
func (s *Store) NotBefore() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cert.Leaf.NotBefore
}

// NotAfter is when the current certificate expires.
func (s *Store) NotAfter() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cert.Leaf.NotAfter
}

// RenewAt is two thirds into the current certificate's lifetime, when the
// collector renews (contract: POST /certificate).
func (s *Store) RenewAt() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	nb, na := s.cert.Leaf.NotBefore, s.cert.Leaf.NotAfter
	return nb.Add(na.Sub(nb) * 2 / 3)
}

// ScopeKeys returns the pinned scope-signing keys.
func (s *Store) ScopeKeys() []ScopeSigningKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]ScopeSigningKey(nil), s.keys...)
}

// Generation counts the identities this store has held: it changes every
// time a renewed certificate becomes current. Two requests made under the
// same generation presented the same certificate.
func (s *Store) Generation() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.gen
}

// current returns the certificate, roots and generation in effect.
func (s *Store) current() (*tls.Certificate, *x509.CertPool, uint64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cert, s.roots, s.gen
}
