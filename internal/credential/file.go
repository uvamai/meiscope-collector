package credential

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path/filepath"
	"runtime"
	"slices"
	"sort"

	"filippo.io/age"

	"github.com/uvamai/meiscope-collector/internal/advice"
	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/statedir"
)

// FileSource reads credentials from an age-encrypted file (the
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
// hardware-backed or vault-backed source.
type FileSource struct {
	// Path is the encrypted credential file. Set creates it; reading a file
	// that does not exist is an error (ErrNoFile).
	Path string
	// IdentityPath is the age identity file (the collector's keystore).
	IdentityPath string
}

// The names of the two files in the state directory, where the collector looks
// for them when no setting says otherwise.
const (
	DefaultFile    = "credentials.age"
	DefaultKeyFile = "credentials-key.txt"
)

// ErrNoFile is returned for a credential file that does not exist. It is not
// ErrNotFound: a wrong path must not look like a file without the credential,
// which some callers accept.
var ErrNoFile = errors.New("the credential file does not exist")

// ErrIdentityPermissions is returned for an identity file others can read.
var ErrIdentityPermissions = errors.New("the identity file must not be accessible to group or others (" + advice.FileRights(runtime.GOOS, "chmod 600") + ")")

// What can be wrong with the two files. The texts are constant; where one is
// returned, the file is named beside it.
//
// The last sentence is for a collector whose hostname key was in the file. Without
// the mark of the mode, which only the end of its setup writes, nothing else stops
// such a collector from sending host names.
const startAgain = ` Put both files back from the same backup. Without one, start again: move both away, run "credential init", store the credentials again, and repeat "credential vault use" if you use a vault. If this collector was set up for metadata-only mode, or that setup was interrupted, its hostname key may be lost too: do not start the service before "privacy init" has worked. It finishes a setup that was never finished, takes the key from the state directory when a copy is there, and otherwise names the way on`

var (
	// ErrNoKeyFile is returned when the credential file is there and its key file is not.
	ErrNoKeyFile = errors.New("the key file of the credential file does not exist." + startAgain)
	// ErrKeyFile is returned for a key file that holds something else.
	ErrKeyFile = errors.New("the key file of the credential file is not an age identity file with an X25519 key." + startAgain)
	// ErrOtherKeyFile is returned when the key file is that of another credential file.
	ErrOtherKeyFile = errors.New("the credential file cannot be decrypted with the identity file: the two do not belong together." + startAgain)
	// ErrFileDamaged is returned for a credential file that was cut or changed.
	ErrFileDamaged = errors.New("the credential file is damaged or not complete." + startAgain)
	// ErrFileContent is returned for a credential file that can be decrypted, but holds something else.
	ErrFileContent = errors.New("the credential file does not hold a reference map, so the collector did not write it." + startAgain)
	// ErrNotBegun is returned when something is to be stored and neither file is there.
	ErrNotBegun = errors.New(`there is no credential file and no key file for one yet: run "meiscope-collector credential init" first`)
)

// Get returns the credential for ref or ErrNotFound.
func (f FileSource) Get(_ context.Context, ref string) (Secret, error) {
	if !refPattern.MatchString(ref) {
		return Secret{}, fmt.Errorf("invalid credential reference %q", ref)
	}
	c, err := f.Contents()
	if err != nil {
		return Secret{}, err
	}
	v, ok := c.values[ref]
	if !ok {
		return Secret{}, ErrNotFound
	}
	return v, nil
}

// vaultNamesEntry is the entry that marks the names that come from a vault.
// It cannot be a credential reference, so nothing can read, set or delete it
// as one, and an older version carries it along when it rewrites the file.
const vaultNamesEntry = "#vault-names"

// Contents is what the file held at one moment.
type Contents struct {
	values map[string]Secret
	// VaultNames are the names marked as coming from a vault; nil when the
	// file has no such mark.
	VaultNames []string
}

// Get returns the value of ref.
func (c Contents) Get(ref string) (Secret, bool) { v, ok := c.values[ref]; return v, ok }

// ErrVaultNames means that the list of names that come from a vault is
// damaged. Contents then still returns the values, so that the list can be
// written again.
var ErrVaultNames = errors.New(`credential file: the list of names that come from the vault is damaged: run "credential vault use" again, or "credential vault off" to stop using the vault`)

// Refs returns the names that have a value, sorted, without the collector's
// own key of the sign-in marks, which nobody sets.
func (c Contents) Refs() []string {
	out := slices.Sorted(maps.Keys(c.values))
	return slices.DeleteFunc(out, func(k string) bool { return k == RefSignInMarkKey })
}

// Raw returns the bytes of the credential file as they are on the disk,
// without decrypting them, for a check whether the file changed.
func (f FileSource) Raw() ([]byte, error) {
	b, _, err := readFile(f.Path)
	return b, err
}

// Contents reads the file once.
func (f FileSource) Contents() (Contents, error) {
	m, err := f.load()
	if err != nil {
		return Contents{}, err
	}
	return contents(m)
}

func contents(m map[string]string) (Contents, error) {
	c := Contents{values: make(map[string]Secret, len(m))}
	var damaged error
	for k, v := range m {
		if k == vaultNamesEntry {
			c.VaultNames = []string{}
			if json.Unmarshal([]byte(v), &c.VaultNames) != nil || c.VaultNames == nil {
				c.VaultNames, damaged = []string{}, ErrVaultNames
			}
		} else if v != "" {
			c.values[k] = NewSecret(v)
		}
	}
	return c, damaged
}

// Refs lists the names the file holds (never the values), without the mark
// for the vault and without the key of the sign-in marks. A name that is not a valid reference is listed too, so that
// the admin sees it: whoever prints the list must not print it as it is.
func (f FileSource) Refs() ([]string, error) {
	m, err := f.load()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(m))
	for k := range m {
		if k != vaultNamesEntry && k != RefSignInMarkKey {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out, nil
}

// LockFile is the lock under which the credential file beside it is changed.
const LockFile = statedir.CredentialsLock

const maxFile = statedir.MaxSetup

// openBeside opens the directory path is in and returns it with the name path
// has there.
func openBeside(path string, create bool) (*statedir.Dir, string, error) {
	path = filepath.Clean(path)
	open := statedir.Open
	if create {
		open = statedir.Create
	}
	d, err := open(filepath.Dir(path))
	if err != nil {
		return nil, "", err
	}
	return d.ForSetup(), filepath.Base(path), nil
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
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("the credential identity %s: %w", f.IdentityPath, ErrNoKeyFile)
	}
	if err != nil {
		return nil, fmt.Errorf("credential identity: %w", err)
	}
	// On Windows statedir has judged the access list, and the mode says nothing.
	if runtime.GOOS != "windows" && mode.Perm()&0o077 != 0 {
		return nil, fmt.Errorf("credential identity %s: %w", f.IdentityPath, ErrIdentityPermissions)
	}
	ids, err := age.ParseIdentities(bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("credential identity %s: %w", f.IdentityPath, ErrKeyFile)
	}
	return ids, nil
}

// HasKeyFile reports whether the key file is there. One that is there and cannot be
// used is an error.
func (f FileSource) HasKeyFile() (bool, error) {
	_, err := f.identities()
	if errors.Is(err, ErrNoKeyFile) {
		return false, nil
	}
	return err == nil, err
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
	var other *age.NoIdentityMatchError
	if errors.As(err, &other) {
		return nil, fmt.Errorf("credential file %s: %w", f.Path, ErrOtherKeyFile)
	}
	if err != nil {
		return nil, fmt.Errorf("credential file %s: %w", f.Path, ErrFileDamaged)
	}
	plain, err := io.ReadAll(io.LimitReader(r, maxFile))
	if err != nil {
		return nil, fmt.Errorf("credential file %s: %w", f.Path, ErrFileDamaged)
	}
	m := map[string]string{}
	if err := json.Unmarshal(plain, &m); err != nil {
		return nil, fmt.Errorf("credential file %s: %w", f.Path, ErrFileContent)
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
		return &fs.PathError{Op: "create", Path: path, Err: fs.ErrExist}
	}
	return err
}

// Set stores value under ref. A file that does not exist yet is created.
func (f FileSource) Set(ref, value string) error {
	return f.WithLock(context.Background(), true, func(l *Locked) error { return l.Set(ref, value) })
}

// Delete removes ref.
func (f FileSource) Delete(ref string) error {
	return f.WithLock(context.Background(), false, func(l *Locked) error { return l.Delete(ref) })
}

// Store is a directory with the credential file in it; *statedir.Dir is one.
type Store interface {
	fsutil.FS
	Read(name string, limit int64) ([]byte, fs.FileMode, error)
	Clean(name string) error
}

// Locked is the credential file while the caller holds its lock: what it reads
// stays true until it writes. The lock also covers the vault setup of the
// collector, which has to agree with this file.
type Locked struct {
	file FileSource
	dir  Store
	name string
}

// LockedIn returns the file name in dir for a caller that holds the lock.
func LockedIn(dir Store, name string, f FileSource) *Locked { return &Locked{f, dir, name} }

// WithLock calls do with the lock. Others that want to change the file wait
// for up to 10 seconds, so do must not wait for anything itself. create makes
// a missing directory. Files that root writes belong to the owner of their
// directory.
func (f FileSource) WithLock(ctx context.Context, create bool, do func(*Locked) error) error {
	d, name, err := openBeside(f.Path, create)
	if err != nil {
		_, err = f.decrypt(nil, err)
		return err
	}
	defer func() { _ = d.Close() }()
	lock, err := d.Lock(ctx, LockFile, statedir.Exclusive, statedir.LockWait)
	if err != nil {
		return fmt.Errorf("%w; nothing was changed", err)
	}
	defer func() { _ = lock.Unlock() }()
	if err := d.Clean(name); err != nil {
		return fmt.Errorf("credential file: %w", err)
	}
	return do(LockedIn(d, name, f))
}

// MaySet says why Set refuses ref, or nil: it is no reference, or names a key
// that the collector makes itself. A mistyped one would make new host-name
// hashes that match none of the old ones.
func MaySet(ref string) error {
	if !refPattern.MatchString(ref) {
		return fmt.Errorf("invalid credential reference %q", ref)
	}
	switch ref {
	case RefHostnameKey, RefHostnameKeyPrevious, RefSignInMarkKey:
		return fmt.Errorf("credential %s: %w", ref, ErrReserved)
	}
	return nil
}

// Set stores value under ref. The reference must be one that MaySet allows
// and the value non-empty.
func (l *Locked) Set(ref, value string) error {
	if err := MaySet(ref); err != nil {
		return err
	}
	if value == "" {
		return errors.New("empty credential value")
	}
	return l.change(true, func(m map[string]string) error {
		if c, _ := contents(m); slices.Contains(c.VaultNames, ref) { // a damaged list is reported by whoever reads through it
			return fmt.Errorf("credential %s comes from the vault: change it there, or take it out of the vault setup first", ref)
		}
		m[ref] = value
		return nil
	})
}

// ErrOtherHostnameKey is returned by KeepHostnameKey when the file has another key.
var ErrOtherHostnameKey = errors.New("the credential file has another hostname key already, which was not replaced")

// KeepHostnameKey stores the hostname key, which Set refuses. A key that is there
// is never replaced by another one: every host would get a new name. The caller
// holds statedir.PrivacyLock alone.
func (l *Locked) KeepHostnameKey(text string) error {
	if text == "" {
		return errors.New("empty credential value")
	}
	return l.change(true, func(m map[string]string) error {
		if old := m[RefHostnameKey]; old != "" && old != text {
			return ErrOtherHostnameKey
		}
		m[RefHostnameKey] = text
		return nil
	})
}

// HostnameKeys are the two keys for host names in the file. An empty one is not
// there.
type HostnameKeys struct {
	Key      Secret // host names are hashed with it
	Previous Secret // was Key before; only for looking up old names
}

// ChangeHostnameKeys stores what edit makes of the two keys, and everything else
// as it is. create allows a file that does not exist yet. The caller holds
// statedir.PrivacyLock alone and has set aside, or been told to drop, what edit
// removes: without its key no old name can be looked up.
func (l *Locked) ChangeHostnameKeys(create bool, edit func(*HostnameKeys)) error {
	return l.change(create, func(m map[string]string) error {
		k := HostnameKeys{NewSecret(m[RefHostnameKey]), NewSecret(m[RefHostnameKeyPrevious])}
		edit(&k)
		for ref, v := range map[string]Secret{RefHostnameKey: k.Key, RefHostnameKeyPrevious: k.Previous} {
			if v.Empty() {
				delete(m, ref)
			} else {
				m[ref] = v.Reveal()
			}
		}
		return nil
	})
}

// Delete removes ref. The keys the collector itself needs are refused: without
// them, data that waits on this host cannot be read any more.
func (l *Locked) Delete(ref string) error {
	if !refPattern.MatchString(ref) {
		return fmt.Errorf("invalid credential reference %q", ref)
	}
	switch ref {
	case RefHostnameKey, RefHostnameKeyPrevious, RefBufferKey, RefSignInMarkKey:
		return fmt.Errorf("credential %s: %w", ref, ErrReserved)
	}
	return l.change(false, func(m map[string]string) error {
		if _, ok := m[ref]; !ok {
			return fmt.Errorf("credential %s: %w", ref, ErrNotFound)
		}
		delete(m, ref)
		return nil
	})
}

// SetVaultNames marks names as coming from a vault and removes their values,
// in one replacement of the file. No names removes the mark.
func (l *Locked) SetVaultNames(names []string) error {
	return l.change(len(names) > 0, func(m map[string]string) error {
		if len(names) == 0 {
			delete(m, vaultNamesEntry)
			return nil
		}
		for _, n := range names {
			delete(m, n)
		}
		b, err := json.Marshal(names)
		if err != nil {
			return err
		}
		m[vaultNamesEntry] = string(b)
		return nil
	})
}

// addSignInMarkKey adds the key that the count of vault sign-ins uses to
// recognise the same secret id without holding it, if it is missing. Every
// write of the file makes it, so that it is there before the first sign-in.
func addSignInMarkKey(m map[string]string) error {
	if m[RefSignInMarkKey] != "" {
		return nil
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return err
	}
	m[RefSignInMarkKey] = base64.StdEncoding.EncodeToString(k)
	clear(k)
	return nil
}

// Contents is FileSource.Contents under the lock.
func (l *Locked) Contents() (Contents, error) {
	m, err := l.load()
	if err != nil {
		return Contents{}, err
	}
	return contents(m)
}

func (l *Locked) load() (map[string]string, error) {
	enc, _, err := l.dir.Read(l.name, maxFile)
	return l.file.decrypt(enc, err)
}

// change replaces the file with what edit makes of its entries, encrypted to
// the identity's recipient. create allows a file that does not exist yet.
func (l *Locked) change(create bool, edit func(m map[string]string) error) error {
	m, err := l.load()
	none := errors.Is(err, ErrNoFile)
	if create && none {
		m, err = map[string]string{}, nil
	}
	if err != nil {
		return err
	}
	if err := edit(m); err != nil {
		return err
	}
	if err := addSignInMarkKey(m); err != nil {
		return err
	}
	ids, err := l.file.identities()
	if none && errors.Is(err, ErrNoKeyFile) {
		return fmt.Errorf("credential identity %s: %w", l.file.IdentityPath, ErrNotBegun)
	}
	if err != nil {
		return err
	}
	var recips []age.Recipient
	for _, id := range ids {
		x, ok := id.(*age.X25519Identity)
		if !ok {
			return fmt.Errorf("credential identity %s: %w", l.file.IdentityPath, ErrKeyFile)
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
		return fmt.Errorf("credential file %s would be %w: more than %d KiB; nothing was changed", l.file.Path, statedir.ErrTooLarge, maxFile>>10)
	}
	return fsutil.Replace(l.dir, l.name, buf.Bytes())
}
