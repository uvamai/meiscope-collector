package credential

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"runtime"
	"sort"
	"time"

	"filippo.io/age"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/statedir"
)

// FileSource reads credentials from an age-encrypted file (ADR-0009: the
// secret stays with the customer; nothing outside this package can read a
// value). The file holds one JSON object {"reference": "value"} encrypted to
// the X25519 recipient of the collector's own identity file (the collector's
// keystore), which is a local file with mode 0600. Every Get decrypts the
// file anew, so values live in memory only for the call that needs them.
//
// Create both files with InitIdentity and SetFile (or the "credential"
// command). The identity file protects the credential file only against
// copies of the credential file taken without the identity file; protect the
// identity file with file permissions and, where the platform allows, a
// hardware-backed or vault-backed source (WP3.4).
type FileSource struct {
	// Path is the encrypted credential file. Set creates it; reading a file
	// that does not exist is an error (ErrNoFile).
	Path string
	// IdentityPath is the age identity file (the collector's keystore).
	IdentityPath string
}

// ErrNoFile is returned for a credential file that does not exist. It is not
// ErrNotFound: a wrong path must not look like a file without the credential,
// which some callers accept.
var ErrNoFile = errors.New("the credential file does not exist")

// ErrIdentityPermissions is returned for an identity file others can read.
var ErrIdentityPermissions = errors.New("the identity file must not be accessible to group or others (chmod 600)")

// Get returns the credential for ref or ErrNotFound.
func (f FileSource) Get(_ context.Context, ref string) (Secret, error) {
	if !refPattern.MatchString(ref) {
		return Secret{}, fmt.Errorf("invalid credential reference %q", ref)
	}
	m, err := f.load()
	if err != nil {
		return Secret{}, err
	}
	v, ok := m[ref]
	if !ok || v == "" {
		return Secret{}, ErrNotFound
	}
	return NewSecret(v), nil
}

// ValidRef says whether ref has the form of a credential reference.
func ValidRef(ref string) bool { return refPattern.MatchString(ref) }

// Refs lists the references the file holds (never the values).
func (f FileSource) Refs() ([]string, error) {
	m, err := f.load()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}

// LockFile is the lock under which the credential file beside it is changed.
const LockFile = "credentials.lock"

const (
	lockWait = 10 * time.Second
	maxFile  = 1 << 20
)

// openBeside opens the directory path is in and returns it with the name path
// has there.
func openBeside(path string, create bool) (*statedir.Dir, string, error) {
	path = filepath.Clean(path)
	open := statedir.Open
	if create {
		open = statedir.Create
	}
	d, err := open(filepath.Dir(path))
	return d, filepath.Base(path), err
}

func readFile(path string) ([]byte, fs.FileMode, error) {
	d, name, err := openBeside(path, false)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = d.Close() }()
	return d.Read(name, maxFile)
}

func (f FileSource) identities() ([]age.Identity, error) {
	b, mode, err := readFile(f.IdentityPath)
	if err != nil {
		return nil, fmt.Errorf("credential identity: %w", err)
	}
	if runtime.GOOS != "windows" && mode.Perm()&0o077 != 0 {
		return nil, fmt.Errorf("credential identity %s: %w", f.IdentityPath, ErrIdentityPermissions)
	}
	ids, err := age.ParseIdentities(bytes.NewReader(b))
	if err != nil {
		return nil, errors.New("credential identity file is not an age identity file")
	}
	return ids, nil
}

// load reads and decrypts the file.
func (f FileSource) load() (map[string]string, error) {
	enc, _, err := readFile(f.Path)
	return f.decrypt(enc, err)
}

// decrypt takes what reading the file gave.
func (f FileSource) decrypt(enc []byte, err error) (map[string]string, error) {
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s; check MEISCOPE_CREDENTIAL_FILE, or create the file with \"meiscope-collector credential set\"", ErrNoFile, f.Path)
	}
	if err != nil {
		return nil, fmt.Errorf("credential file: %w", err)
	}
	ids, err := f.identities()
	if err != nil {
		return nil, err
	}
	r, err := age.Decrypt(bytes.NewReader(enc), ids...)
	if err != nil {
		return nil, errors.New("credential file cannot be decrypted with the identity file")
	}
	plain, err := io.ReadAll(io.LimitReader(r, maxFile))
	if err != nil {
		return nil, errors.New("credential file is damaged")
	}
	m := map[string]string{}
	if err := json.Unmarshal(plain, &m); err != nil {
		return nil, errors.New("credential file does not hold a reference map")
	}
	return m, nil
}

// InitIdentity creates a new age identity file with mode 0600. It refuses to
// overwrite an existing file.
func InitIdentity(path string) error {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return err
	}
	d, name, err := openBeside(path, true)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	err = fsutil.CreateNew(d, name, []byte("# meiscope-collector credential keystore (age identity); keep private\n"+id.String()+"\n"))
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s already exists", path)
	}
	return err
}

// Set stores value under ref, re-encrypting the whole file to the identity's
// recipient. The reference must be valid and the value non-empty. A file that
// does not exist yet is created. Two commands that set values at the same time
// wait for each other. Set by root, the file belongs to the owner of its
// directory.
func (f FileSource) Set(ref, value string) error {
	if !refPattern.MatchString(ref) {
		return fmt.Errorf("invalid credential reference %q", ref)
	}
	if value == "" {
		return errors.New("empty credential value")
	}
	d, name, err := openBeside(f.Path, true)
	if err != nil {
		return fmt.Errorf("credential file: %w", err)
	}
	defer func() { _ = d.Close() }()
	lock, err := d.Lock(context.Background(), LockFile, statedir.Exclusive, lockWait)
	if err != nil {
		return fmt.Errorf("%w; nothing was stored", err)
	}
	defer func() { _ = lock.Unlock() }()
	if err := d.Clean(name); err != nil {
		return fmt.Errorf("credential file: %w", err)
	}
	enc, _, err := d.Read(name, maxFile)
	m, err := f.decrypt(enc, err)
	if errors.Is(err, ErrNoFile) {
		m, err = map[string]string{}, nil
	}
	if err != nil {
		return err
	}
	m[ref] = value
	ids, err := f.identities()
	if err != nil {
		return err
	}
	var recips []age.Recipient
	for _, id := range ids {
		x, ok := id.(*age.X25519Identity)
		if !ok {
			return errors.New("credential identity must be an X25519 identity")
		}
		recips = append(recips, x.Recipient())
	}
	plain, err := json.Marshal(m)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, recips...)
	if err != nil {
		return err
	}
	if _, err := w.Write(plain); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	if buf.Len() > maxFile {
		return fmt.Errorf("the credential file would be larger than %d KiB; nothing was stored", maxFile>>10)
	}
	return fsutil.Replace(d, name, buf.Bytes())
}
