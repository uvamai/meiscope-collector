package vault

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/uvamai/meiscope-collector/internal/advice"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/statedir"
)

// FileName is the installed setup in the state directory.
const FileName = "vault.json"

// Reader reads one credential from the vault. An error never contains a
// value, a path or text of the vault's answer, and is never
// credential.ErrNotFound: callers take that for "not configured".
type Reader interface {
	Read(ctx context.Context, name string, e Entry) (credential.Secret, error)
}

var (
	// ErrNoReader is returned while the program has no reader for the vault.
	ErrNoReader = errors.New("this version of the collector cannot read a vault yet")
	// ErrSetup means that a name comes from the vault, or may do so, but the
	// setup that says where is missing or cannot be used.
	ErrSetup = errors.New("the vault setup is missing or damaged")
	// ErrNoAccess means that this user cannot see whether there is a setup.
	ErrNoAccess = errors.New("the collector's state directory cannot be read by this user, so it is not known whether this credential comes from a vault: run the command " + advice.Elevate(runtime.GOOS))
	// ErrBoth means that a name is in the vault setup and in the file.
	ErrBoth = errors.New("it is in the vault setup and in the credential file, and the file may hold an old value")
	// ErrOtherUse means that the setup keeps the credential for another part
	// of the collector.
	ErrOtherUse = errors.New("the vault setup does not allow this use of it")
)

// Load reads the installed setup in dir. Without one the error is
// fs.ErrNotExist, and errNotSeen when this user may not open dir.
func Load(dir string, env Env) (*Config, error) {
	d, err := statedir.Open(dir)
	if errors.Is(err, fs.ErrPermission) {
		return nil, fmt.Errorf("vault setup: %w (%w)", errNotSeen, err)
	}
	if err != nil {
		return nil, fmt.Errorf("vault setup: %w", err)
	}
	defer func() { _ = d.Close() }()
	var c *Config
	b, _, err := d.ForSetup().Read(FileName, MaxFile)
	if err == nil {
		c, err = Parse(b, env)
	}
	if err == nil && c.Connection().CAFile != "" {
		err = errors.New(`it was not installed with "credential vault use"`)
	}
	if err != nil {
		return nil, fmt.Errorf("vault setup: %w", err)
	}
	return c, nil
}

var errNotSeen = errors.New("the state directory is closed to this user")

// ReadFile reads and checks the setup in path, a file of the admin. Its
// errors name the file, once.
func ReadFile(path string, env Env) (*Config, error) {
	b, err := readAdmin(path, MaxFile)
	if err != nil {
		return nil, err
	}
	c, err := Parse(b, env)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Clean(path), err)
	}
	return c, nil
}

// readAdmin reads a file the admin names. It decides where the collector's
// sign-in secret is sent and whom it trusts there, so nobody else may be able
// to change it. A pipe or a device is refused, because reading it could wait
// for ever.
func readAdmin(path string, limit int64) ([]byte, error) {
	path = filepath.Clean(path)
	f, err := openAdmin(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s is larger than %d KiB", path, limit>>10)
	}
	return b, nil
}

// Source is the collector's credential source: names listed in the vault
// setup come from the vault only, all others from the local source. A name is
// tied to its place, so a failure never makes the collector use a value from
// the other one.
type Source struct {
	file   *credential.FileSource // nil: no credential file is set up
	other  credential.Source      // used when file is nil
	env    Env
	conf   *Config // nil: none, or not usable
	broken error   // why conf is nil although a setup is there
	reader Reader  // nil: this program has none
	noRead error   // why reader is nil
	user   string
}

// ReaderMaker builds the reader for a setup. own reads the collector's own
// secrets, such as the secret id that opens the vault.
type ReaderMaker func(c *Config, own OwnFunc) (Reader, error)

// Open returns the source for the setup in dir, which is read once, here. A
// setup that cannot be used is not an error of Open: it stops the credentials
// that come from the vault, and nothing else.
func Open(dir string, env Env, file *credential.FileSource, other credential.Source, reader Reader) *Source {
	return OpenWith(dir, env, file, other, func(*Config, OwnFunc) (Reader, error) {
		if reader == nil {
			return nil, ErrNoReader
		}
		return reader, nil
	})
}

// OpenWith is Open with a reader that build makes when there is a setup.
func OpenWith(dir string, env Env, file *credential.FileSource, other credential.Source, build ReaderMaker) *Source {
	s := &Source{file: file, other: other, env: env}
	conf, err := Load(dir, env)
	switch {
	case err == nil:
		s.conf = conf
		s.reader, s.noRead = build(conf, s.Own)
		if s.reader == nil && s.noRead == nil {
			s.noRead = ErrNoReader
		}
	case !errors.Is(err, fs.ErrNotExist):
		s.broken = err
	}
	return s
}

// For implements credential.For.
func (s *Source) For(user string) credential.Source {
	c := *s
	c.user = user
	return &c
}

// Own implements credential.Own: the collector's own secrets are never in a
// vault.
func (s *Source) Own(ctx context.Context, ref string) (credential.Secret, error) {
	if !s.env.reserved(ref) {
		return credential.Secret{}, fmt.Errorf("credential %s is not one of the collector's own secrets", ref)
	}
	if s.file != nil {
		return s.file.Get(ctx, ref)
	}
	return s.other.Get(ctx, ref)
}

// Get implements credential.Source.
func (s *Source) Get(ctx context.Context, ref string) (credential.Secret, error) {
	if !credential.ValidRef(ref) {
		return credential.Secret{}, fmt.Errorf("invalid credential reference %q", ref)
	}
	if s.env.reserved(ref) {
		return credential.Secret{}, credential.ErrReserved
	}
	var entry Entry
	listed := false
	if s.conf != nil {
		entry, listed = s.conf.Credentials[ref]
	}
	var local credential.Contents
	if s.file != nil {
		c, err := s.file.Contents()
		// Without the file it is not known whether the name is in both
		// places, and there is no secret to sign in with. Only a managed
		// identity needs none.
		if err != nil && (!listed || !s.conf.managedIdentity()) {
			return credential.Secret{}, err
		}
		local = c
	}
	value, inFile := local.Get(ref)
	noAccess := errors.Is(s.broken, errNotSeen)
	switch {
	case listed && inFile:
		return credential.Secret{}, fmt.Errorf(`%w: if you have just changed the vault setup, restart the collector; if not, run "credential delete %s"`, ErrBoth, ref)
	case listed:
		return s.read(ctx, ref, entry)
	case slices.Contains(local.VaultNames, ref):
		return credential.Secret{}, s.setupError(ref)
	case s.broken != nil && local.VaultNames == nil && !noAccess:
		// The installation of the setup did not finish, or an older
		// credential file was put back: a value in it may be an old one.
		return credential.Secret{}, s.setupError(ref)
	case inFile:
		return value, nil
	case s.broken != nil:
		return credential.Secret{}, s.setupError(ref) // the setup may have listed it
	case s.file == nil:
		return s.other.Get(ctx, ref)
	}
	return credential.Secret{}, credential.ErrNotFound
}

func (s *Source) setupError(ref string) error {
	if errors.Is(s.broken, fs.ErrPermission) {
		return fmt.Errorf("%w (%w)", ErrNoAccess, s.broken)
	}
	const advice = `run "credential vault use" again, or "credential vault off" to stop using the vault; if you have just done so, restart the collector`
	if s.broken != nil {
		return fmt.Errorf("%w (%w), so %s is not used: %s", ErrSetup, s.broken, ref, advice)
	}
	return fmt.Errorf("%w for %s: %s", ErrSetup, ref, advice)
}

func (s *Source) read(ctx context.Context, ref string, e Entry) (credential.Secret, error) {
	if e.For != "" && e.For != s.user {
		return credential.Secret{}, fmt.Errorf("%w: %s is for %s only", ErrOtherUse, ref, e.For)
	}
	if s.reader == nil {
		return credential.Secret{}, fmt.Errorf("vault: %w", s.noRead)
	}
	v, err := s.reader.Read(ctx, ref, e)
	if err != nil {
		if errors.Is(err, credential.ErrNotFound) {
			err = errors.New(err.Error()) // see Reader
		}
		return credential.Secret{}, fmt.Errorf("vault: %w", err)
	}
	if v.Empty() {
		return credential.Secret{}, errors.New("vault: the value is empty")
	}
	return v, nil
}

func (c *Config) managedIdentity() bool { return c.Azure != nil && c.Azure.Auth == AuthManagedIdentity }
