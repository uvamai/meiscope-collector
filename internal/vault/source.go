package vault

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/uvamai/meiscope-collector/internal/credential"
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
	// ErrSetup means that a name comes from the vault, but the setup that
	// says where is missing or cannot be used.
	ErrSetup = errors.New(`the vault setup is missing or damaged: run "credential vault use" again; if you have just done so, restart the collector`)
	// ErrBoth means that a name is in the vault setup and in the file.
	ErrBoth = errors.New(`it is in the vault setup and in the credential file, and the file may hold an old value: run "credential delete" for it`)
	// ErrOtherUse means that the setup keeps the credential for another part
	// of the collector.
	ErrOtherUse = errors.New("the vault setup does not allow this use of it")
)

// Load reads the installed setup in dir. Without one the error is
// fs.ErrNotExist.
func Load(dir string, env Env) (*Config, error) {
	c, err := ReadFile(filepath.Join(dir, FileName), env)
	if err == nil && c.Connection().CAFile != "" {
		err = errors.New(`it was not installed with "credential vault use"`)
	}
	if err != nil {
		return nil, fmt.Errorf("vault setup: %w", err)
	}
	return c, nil
}

// ReadFile reads and checks the setup in path.
func ReadFile(path string, env Env) (*Config, error) {
	b, err := readRegular(path, MaxFile)
	if err != nil {
		return nil, err
	}
	return Parse(b, env)
}

// readRegular reads a file that is not larger than limit. A pipe or a device
// is refused, because reading it could wait for ever.
func readRegular(path string, limit int64) ([]byte, error) {
	path = filepath.Clean(path)
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path) //nolint:gosec // a file the admin names or the collector's own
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
	user   string
}

// Open returns the source for the setup in dir, which is read once, here. A
// setup that cannot be used is not an error of Open: it stops the credentials
// that come from the vault, and nothing else.
func Open(dir string, env Env, file *credential.FileSource, other credential.Source, reader Reader) *Source {
	s := &Source{file: file, other: other, env: env, reader: reader}
	conf, err := Load(dir, env)
	switch {
	case err == nil:
		s.conf = conf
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
	switch {
	case listed && inFile:
		return credential.Secret{}, ErrBoth
	case listed:
		return s.read(ctx, ref, entry)
	case slices.Contains(local.VaultNames, ref):
		return credential.Secret{}, s.setupError()
	case inFile:
		return value, nil
	case s.broken != nil:
		return credential.Secret{}, s.setupError() // the setup may have listed it
	case s.file == nil:
		return s.other.Get(ctx, ref)
	}
	return credential.Secret{}, credential.ErrNotFound
}

func (s *Source) setupError() error {
	if s.broken != nil {
		return fmt.Errorf("%w (%w)", ErrSetup, s.broken)
	}
	return ErrSetup
}

func (s *Source) read(ctx context.Context, ref string, e Entry) (credential.Secret, error) {
	if e.For != "" && e.For != s.user {
		return credential.Secret{}, ErrOtherUse
	}
	if s.reader == nil {
		return credential.Secret{}, ErrNoReader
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
