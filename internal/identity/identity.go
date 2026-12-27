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
	"context"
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
	"io"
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

	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/statedir"
)

// Files in the state directory.
const (
	identityFile  = "identity.pem"    // PRIVATE KEY + CERTIFICATE chain, and the Mark; 0600
	caFile        = "ca.pem"          // the core's CA bundle, pinned
	scopeKeysFile = "scope-keys.json" // the pinned scope-signing keys
	metaFile      = "identity.json"   // collector id and core URL
)

// LockFile is the lock under which the identity files are written.
const LockFile = statedir.IdentityLock

// lockWait is how long a writer waits for another one. A variable for tests.
var lockWait = 10 * time.Second

// identityNames are the files Save and Replace write, in that order:
// identity.pem last, because its rename makes the new key and certificate
// current together. Reload in another process takes the four files as soon as
// it sees a later certificate, and only then: a file written after
// identity.pem could be missed, and a scope-signing key that the core has
// retired would stay trusted.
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
	mark  []byte // markBlock of identity.pem when it was loaded or written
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
	return save(dir, core, key, cred, false)
}

// save is Save; locked says that the caller holds the lock for the identity
// files already.
func save(dir, core string, key crypto.Signer, cred Credentials, locked bool) (*Store, error) {
	p, err := check(key, cred)
	if err != nil {
		return nil, err
	}
	files, err := openStateDir(dir, nil)
	if err != nil {
		return nil, fmt.Errorf("state directory: %w", err)
	}
	defer func() { _ = files.Close() }()
	s := &Store{dir: dir}
	if err := s.write(files, core, key, cred, p, locked); err != nil {
		return nil, err
	}
	return s, nil
}

// stateFiles writes files into the open state directory. Root enrolling into a
// directory another user owns (the packaged service's user) gives them to that
// user as it makes them.
type stateFiles struct {
	*statedir.Dir
	root *os.Root
}

// Rename implements fsutil.FS; tests look at the files at that moment.
func (s stateFiles) Rename(from, to string) error { return renameIn(s.root, from, to) }

func newStateFiles(root *os.Root) (stateFiles, error) {
	d, err := handOver(root)
	return stateFiles{d, root}, err
}

// openStateDir opens dir for writing an identity into it: it creates dir
// (0700) if needed and makes it owner-only. vet, when not nil, can refuse the
// opened directory before its mode is changed. The caller closes the result.
func openStateDir(dir string, vet func(*os.Root) error) (stateFiles, error) {
	// One handle on the directory for everything that follows: the owner is
	// read from it and every file is created, handed over and renamed through
	// it. A directory that another user swaps for a link after this point is
	// not followed: root keeps writing into the directory it opened, for the
	// owner it read there. dir itself may
	// be a link: systemd makes it one for a dynamic user's state directory.
	root, err := statedir.OpenRoot(dir, true)
	if err != nil {
		return stateFiles{}, err
	}
	opened(root)
	if vet != nil {
		err = vet(root)
	}
	if err == nil {
		err = ownerOnly(root) // a directory needs x; 0700 is owner-only
	}
	var files stateFiles
	if err == nil {
		files, err = newStateFiles(root)
	}
	if err != nil {
		_ = root.Close()
		return stateFiles{}, err
	}
	return files, nil
}

// probePrefix starts the name of the file CheckHandOver writes.
const probePrefix = ".enrol-check-"

// probeSize is more than the identity files take together.
const probeSize = 32 << 10

// Reservation is a state directory that Reserve checked. It holds
// statedir.PrivacyLock, which keeps every process that collects away, and the
// lock for the identity files.
type Reservation struct {
	dir        string
	mode, lock *statedir.Lock
}

// Save is the function Save for the reserved directory, under the lock that
// the reservation holds. After Release it writes nothing.
func (r *Reservation) Save(core string, key crypto.Signer, cred Credentials) (*Store, error) {
	if r.lock == nil {
		return nil, errors.New("state directory: its reservation was given back before the identity was written")
	}
	return save(r.dir, core, key, cred, true)
}

// Release gives the locks back. It may be called more than once.
func (r *Reservation) Release() error {
	if r.lock == nil {
		return nil
	}
	lock, mode := r.lock, r.mode
	r.lock, r.mode = nil, nil
	return errors.Join(lock.Unlock(), mode.Unlock())
}

// CheckHandOver is Reserve without keeping the locks.
func CheckHandOver(dir string, ours ...string) error {
	r, err := Reserve(dir, ours...)
	if err != nil {
		return err
	}
	return r.Release()
}

// Reserve reports whether Save could keep an identity in dir, before the
// caller spends anything on it (an enrolment code). It prepares dir as Save
// does (created if missing, mode 0700), then writes one file of zeros there
// with the steps Save uses, the hand-over to the directory's owner included,
// and removes it. Then it takes two locks and keeps them until Release. With
// the first no process that collects uses the directory, and none starts to.
// The second is the one under which the identity files are written: nobody else
// who writes or cleans up there can stand in the way of the Save of the
// reservation. Another enrolment can have ended while Reserve waited, so the
// caller looks again whether there is an identity. For the files
// it is a check, not a guarantee: Save takes every step again.
//
// Making a directory owner-only locks everybody else out of it, so one that
// seems to be shared is refused first and left as it is (notShared), and so
// is one with a directory in place of an identity file (noneInTheWay). An
// empty shared directory without the sticky bit is not recognised. ours names what the collector may already keep in dir besides the identity.
// Save has no such check: a renewal must go on working in a directory that
// is in use already.
func Reserve(dir string, ours ...string) (*Reservation, error) {
	files, err := openStateDir(dir, func(r *os.Root) error {
		if err := notShared(r, ours); err != nil {
			return err
		}
		return noneInTheWay(r)
	})
	if errors.Is(err, errInTheWay) {
		return nil, fmt.Errorf("the state directory %s holds %w, where enrol writes a file: move it away. The enrolment code was not used", dir, err)
	}
	if errors.Is(err, errShared) {
		return nil, fmt.Errorf("the state directory %s %w. enrol would close it to every other user. Set MEISCOPE_STATE_DIR to a directory that only the collector uses; if this one is, run chmod 700 on it first. The enrolment code was not used", dir, err)
	}
	if err != nil {
		return nil, cannotKeep(dir, err)
	}
	defer func() { _ = files.Close() }()
	name := probePrefix + rand.Text()
	if err := fsutil.Replace(files, name, make([]byte, probeSize)); err != nil {
		if errors.Is(err, statedir.ErrHandOver) {
			return nil, fmt.Errorf("state directory %s belongs to another user, and the identity files cannot be given to that user (%w): run enrol as root with the CAP_CHOWN capability, or as the directory's owner. The enrolment code was not used", dir, err)
		}
		return nil, cannotKeep(dir, err)
	}
	if err := files.Remove(name); err != nil {
		return nil, cannotKeep(dir, err)
	}
	mode, err := files.Lock(context.Background(), statedir.PrivacyLock, statedir.Exclusive, lockWait)
	if errors.Is(err, statedir.ErrLocked) {
		return nil, fmt.Errorf("the state directory %s is in use (%w): stop the service first (systemctl stop meiscope-collector), and every other command of the collector, another enrol too. The enrolment code was not used", dir, err)
	}
	if err != nil {
		return nil, cannotKeep(dir, err)
	}
	lock, err := files.lock()
	if err != nil {
		_ = mode.Unlock()
	}
	if errors.Is(err, statedir.ErrLocked) {
		return nil, fmt.Errorf("another process is writing the identity in the state directory %s (%w): try again when it has ended. The enrolment code was not used", dir, err)
	}
	if err != nil {
		return nil, cannotKeep(dir, err)
	}
	return &Reservation{dir: dir, mode: mode, lock: lock}, nil
}

// lock takes the lock for writing the identity files.
func (s stateFiles) lock() (*statedir.Lock, error) {
	return s.Lock(context.Background(), LockFile, statedir.Exclusive, lockWait)
}

// clean removes what a crash left of the identity files. The caller holds the
// lock.
func clean(d *statedir.Dir) error {
	var errs []error
	for _, name := range identityNames {
		errs = append(errs, d.Clean(name))
	}
	return errors.Join(errs...)
}

// Clean removes the temporary files that an interrupted enrolment or renewal
// left in dir: one of them can hold a private key. It is called at the start
// of the service and changes nothing, the lock included, when there are none.
func Clean(dir string) error {
	d, err := statedir.Open(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	if left, err := d.Leftovers(identityNames...); err != nil || !left {
		return err
	}
	lock, err := stateFiles{Dir: d}.lock() // waits for a writer, whose files these may be
	if err != nil {
		return err
	}
	defer func() { _ = lock.Unlock() }()
	return clean(d)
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
	known := slices.Concat([]string{"lost+found"}, statedir.LockFiles(), identityNames, ours)
	// In parts and up to a limit: another user may have filled the directory.
	for seen := 0; ; {
		names, err := d.Readdirnames(namesAtOnce)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		for _, n := range names {
			if !slices.ContainsFunc(known, func(k string) bool {
				return n == k || strings.HasPrefix(n, "."+k+".") || strings.HasPrefix(n, "."+k+"-")
			}) && !strings.HasPrefix(n, probePrefix) && !strings.HasPrefix(n, "."+probePrefix) {
				return fmt.Errorf("%w (its mode is %v and it holds %q)", errShared, st.Mode(), n)
			}
		}
		if err != nil || len(names) == 0 {
			return nil
		}
		if seen += len(names); seen > statedir.MaxEntries {
			return fmt.Errorf("%w (it holds more than %d entries)", errShared, statedir.MaxEntries)
		}
	}
}

const namesAtOnce = 1000

func cannotKeep(dir string, err error) error {
	return fmt.Errorf("the identity cannot be kept in the state directory %s (%w): run enrol as root, or as the user that owns the directory, and check that it is writable and has mode 0700. The enrolment code was not used", dir, err)
}

// write persists cred in the state directory and swaps it into
// memory. The CA bundle, the scope
// keys and the metadata are written before identity.pem, whose rename makes
// the new key and certificate current together.
func (s *Store) write(files stateFiles, core string, key crypto.Signer, cred Credentials, p parsed, locked bool) error {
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
	if !locked {
		lock, err := files.lock()
		if err != nil {
			return fmt.Errorf("state directory: %w", err)
		}
		defer func() { _ = lock.Unlock() }()
	}
	s.mu.RLock()
	mark, renewal := s.mark, s.gen > 0
	s.mu.RUnlock()
	if renewal {
		// Under the lock and from the disk: a command may have set the mark
		// since this process read the file.
		if now, err := readMarkBlock(s.dir); err == nil {
			mark = now
		} else if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("state directory: %w", err)
		}
	}
	idPEM = append(idPEM, mark...)
	_ = clean(files.Dir) // not a reason to lose the new identity; the next start tries again and reports it
	if err := writeFiles(files, map[string][]byte{
		caFile:        []byte(cred.CABundle),
		scopeKeysFile: append(keys, '\n'),
		metaFile:      append(m, '\n'),
		identityFile:  idPEM,
	}); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gen++
	s.id, s.core = cred.CollectorID, core
	s.cert, s.roots, s.mark = p.cert, p.roots, mark
	s.keys = append([]ScopeSigningKey(nil), cred.ScopeSigningKeys...)
	return nil
}

// writeFiles writes the identity files, data by name, in the order of
// identityNames. A name without content is an error, and then no file is
// written: an empty file must never replace a good one.
func writeFiles(files stateFiles, data map[string][]byte) error {
	for _, name := range identityNames {
		if len(data[name]) == 0 {
			return fmt.Errorf("write %s: no content for it; nothing was written", name)
		}
	}
	for _, name := range identityNames {
		if err := fsutil.Replace(files, name, data[name]); err != nil {
			return err
		}
	}
	return nil
}

// renameIn gives a finished temporary file its final name. It is a variable
// so that a test can look at the file at the moment it gets that name.
var renameIn = (*os.Root).Rename

// handOver looks for the owner of the open directory. It is a variable so that
// a test can have it fail.
var handOver = statedir.New

// opened is called by Save with the directory handle right after it is
// opened, before anything is read from or written through it. It does
// nothing; a test sets it to swap the directory's path at that moment.
var opened = func(*os.Root) {}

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
			return nil, noIdentity(dir)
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
	return parse(dir, func(name string) ([]byte, error) { return os.ReadFile(filepath.Clean(filepath.Join(dir, name))) })
}

func noIdentity(dir string) error {
	return fmt.Errorf("not enrolled: no %s in %s (run meiscope-collector enrol)", identityFile, dir)
}

// parse makes the Store of dir from its files, which read returns by name.
func parse(dir string, read func(name string) ([]byte, error)) (*Store, error) {
	// identity.pem is read before the three files that go with it, as it is
	// written after them (identityNames): a renewal saved meanwhile gives the
	// old certificate, which Reload does not take, never the new one with an
	// old file.
	raw, err := read(identityFile)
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
		case markType: // read by ReadMark; a damaged one does not stop a renewal
		default:
			return nil, fmt.Errorf("%s: unexpected %q block", identityFile, b.Type)
		}
	}
	if key == nil {
		return nil, fmt.Errorf("%s holds no private key", identityFile)
	}
	ca, err := read(caFile)
	if err != nil {
		return nil, err
	}
	var keys []ScopeSigningKey
	if err := readJSON(read, scopeKeysFile, &keys); err != nil {
		return nil, err
	}
	var m meta
	if err := readJSON(read, metaFile, &m); err != nil {
		return nil, err
	}
	cred := Credentials{CollectorID: m.CollectorID, CertificateChain: string(chain), CABundle: string(ca), ScopeSigningKeys: keys}
	p, err := check(key, cred)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	return &Store{
		dir: dir, gen: 1, id: m.CollectorID, core: m.CoreURL,
		cert: p.cert, roots: p.roots, keys: keys, mark: markBlock(raw),
	}, nil
}

func readJSON(read func(name string) ([]byte, error), name string, v any) error {
	b, err := read(name)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", name, err)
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
	files, err := newStateFiles(root)
	if err != nil {
		return fmt.Errorf("state directory: %w", err)
	}
	return s.write(files, s.CoreURL(), key, cred, p, false)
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
