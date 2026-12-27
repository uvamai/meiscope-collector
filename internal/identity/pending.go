package identity

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/statedir"
)

// The core ends the old certificate when the new one is first used. Where a
// power loss within seconds can take a new file back (Windows), a renewal that
// was used at once could be lost with the old certificate already ended. So it is
// saved in a file of its own first (SaveRenewal), and used when that file is
// surely on the disk (UseRenewal). enrol.Renewer has the times.
const (
	// PendingFile holds a renewal that is saved and perhaps not used yet, with
	// its private key.
	PendingFile = "renewal.pending"
	// DamagedFile is a PendingFile that could not be read. The next renewal
	// that is used removes it.
	DamagedFile = "renewal.damaged"
)

// ownNames are all files of an identity that can be in a state directory.
var ownNames = append([]string{PendingFile, DamagedFile}, identityNames...)

var (
	// ErrRenewalDeleted is returned when a saved renewal did not follow the identity that is on
	// disk now. It was deleted and not used.
	ErrRenewalDeleted = errors.New("a saved renewal does not belong to the present identity: it was deleted and not used")
	// ErrRenewalDamaged is returned when a saved renewal could not be read and is DamagedFile
	// now.
	ErrRenewalDamaged = errors.New("a saved renewal cannot be read: it was set aside as " + DamagedFile + " and not used. If the core refuses this collector's certificate from now on, enrol it again")
	// ErrRenewalUndecided is returned when the identity on disk could not be read, so nothing
	// says whether the saved renewal belongs to it. It is kept.
	ErrRenewalUndecided = errors.New("a saved renewal is kept and not used, because the present identity cannot be read")
)

// Renewal says how far a saved renewal is.
type Renewal int

const (
	// NoRenewal means that none is saved.
	NoRenewal Renewal = iota
	// RenewalSaved means that it is on disk beside the identity in use.
	RenewalSaved
	// RenewalUsed means that it is the identity in use, and its file is still there.
	RenewalUsed
)

const (
	pendingText   = "MEISRNWL"
	pendingFormat = 1
)

// pending is the content of PendingFile behind its stamp and checksum.
type pending struct {
	CoreURL    string `json:"core_url"`
	PrivateKey []byte `json:"private_key"` // PKCS #8
	Credentials
}

// encode returns the file: a stamp, a SHA-256 over the stamp and all that
// follows, and the content.
func (p pending) encode() ([]byte, error) {
	b, err := json.Marshal(p) //nolint:gosec // the key belongs into this file, which only the collector may read
	if err != nil {
		return nil, err
	}
	stamp := fsutil.Stamp(pendingText, pendingFormat)
	sum := sha256.Sum256(append(bytes.Clone(stamp), b...))
	return append(append(stamp, sum[:]...), b...), nil
}

// renewal is a saved renewal that was read and checked.
type renewal struct {
	core string
	key  crypto.Signer
	cred Credentials
	parsed
}

func parsePending(raw []byte) (r renewal, err error) {
	if err := fsutil.CheckStamp(raw, pendingText, pendingFormat); err != nil {
		return r, err
	}
	if len(raw) < fsutil.StampSize+sha256.Size {
		return r, fsutil.ErrDamaged
	}
	sum, b := raw[fsutil.StampSize:fsutil.StampSize+sha256.Size], raw[fsutil.StampSize+sha256.Size:]
	if got := sha256.Sum256(append(bytes.Clone(raw[:fsutil.StampSize]), b...)); !bytes.Equal(got[:], sum) {
		return r, fsutil.ErrDamaged
	}
	var p pending
	if json.Unmarshal(b, &p) != nil { // its error could show a part of the content
		return r, fsutil.ErrDamaged
	}
	k, err := x509.ParsePKCS8PrivateKey(p.PrivateKey)
	key, ok := k.(crypto.Signer)
	if err != nil || !ok {
		return r, fsutil.ErrDamaged
	}
	r = renewal{core: p.CoreURL, key: key, cred: p.Credentials}
	r.parsed, err = check(key, p.Credentials)
	return r, err
}

// inStateDir runs do with the open state directory, under the lock for the
// identity files.
func (s *Store) inStateDir(do func(files stateFiles) error) error {
	s.replaceMu.Lock()
	defer s.replaceMu.Unlock()
	root, err := statedir.OpenRoot(s.dir, false)
	if err != nil {
		return fmt.Errorf("state directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	files, err := newStateFiles(root)
	if err != nil {
		return fmt.Errorf("state directory: %w", err)
	}
	lock, err := files.lock()
	if err != nil {
		return fmt.Errorf("state directory: %w", err)
	}
	defer func() { _ = lock.Unlock() }()
	return do(files)
}

// SaveRenewal checks renewed credentials as Replace does and saves them without
// using them: the identity stays as it is. A certificate that was not issued
// later than the present one is refused, because UseRenewal would not take it.
func (s *Store) SaveRenewal(key crypto.Signer, cred Credentials) error {
	p, err := check(key, cred)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("encode private key: %w", err)
	}
	b, err := pending{CoreURL: s.CoreURL(), PrivateKey: der, Credentials: cred}.encode()
	if err != nil {
		return err
	}
	return s.inStateDir(func(files stateFiles) error {
		if err := s.follows(cred); err != nil {
			return err
		}
		if !p.cert.Leaf.NotBefore.After(s.NotBefore()) {
			return fmt.Errorf("credentials: the renewed certificate was not issued later than the present one (%s, %s)",
				p.cert.Leaf.NotBefore.UTC().Format(time.RFC3339), s.NotBefore().UTC().Format(time.RFC3339))
		}
		_ = clean(files.Dir) // as in write
		return fsutil.Replace(files, PendingFile, b)
	})
}

// SavedRenewal looks for a saved renewal, decides whether it may be used, and
// returns its certificate. One that may never be used is removed
// (ErrRenewalDeleted, ErrRenewalDamaged). With any other error the file is
// kept, and the question can be asked again.
func (s *Store) SavedRenewal() (state Renewal, leaf *x509.Certificate, err error) {
	err = s.inStateDir(func(files stateFiles) error {
		r, st, err := s.decide(files)
		if err == nil && st != NoRenewal {
			state, leaf = st, r.cert.Leaf
		}
		return err
	})
	return state, leaf, err
}

// decide reads PendingFile and compares it with the identity on disk. The caller
// holds the lock.
func (s *Store) decide(files stateFiles) (r renewal, state Renewal, _ error) {
	raw, _, err := files.Read(PendingFile, statedir.MaxSetup)
	if errors.Is(err, fs.ErrNotExist) {
		return r, NoRenewal, nil
	}
	if err == nil {
		r, err = parsePending(raw)
		clear(raw)
	} else if !errors.Is(err, statedir.ErrRefused) && !errors.Is(err, statedir.ErrTooLarge) {
		return r, NoRenewal, err // it may be readable the next time
	}
	if err != nil {
		return r, NoRenewal, errors.Join(fmt.Errorf("%w: %w", ErrRenewalDamaged, err), files.Rename(PendingFile, DamagedFile))
	}
	now, err := Load(s.dir)
	if err != nil {
		return r, NoRenewal, fmt.Errorf("%w: %w", ErrRenewalUndecided, err)
	}
	switch {
	case bytes.Equal(r.cert.Certificate[0], now.cert.Certificate[0]):
		return r, RenewalUsed, nil
	case r.cred.CollectorID == now.id && r.core == now.core && r.cert.Leaf.NotBefore.After(now.NotBefore()) && keysPinned(r.cred.ScopeSigningKeys, now.keys) == nil:
		return r, RenewalSaved, nil
	}
	return r, NoRenewal, errors.Join(ErrRenewalDeleted, files.Remove(PendingFile))
}

// FlushRenewal writes the saved renewal out to the disk. Only nil means that it
// is there.
func (s *Store) FlushRenewal() error { return s.flush(PendingFile) }

// FlushIdentity does the same for the files of the identity in use.
func (s *Store) FlushIdentity() error { return s.flush(identityNames...) }

// syncName is fsutil.SyncName, for a test to look at the calls.
var syncName = fsutil.SyncName

func (s *Store) flush(names ...string) error {
	return s.inStateDir(func(files stateFiles) error {
		var errs []error
		for _, name := range names {
			errs = append(errs, syncName(files, name))
		}
		return errors.Join(errs...)
	})
}

// UseRenewal makes the saved renewal the identity, on disk and in memory. Its
// file stays until DropRenewal. When the renewal is on disk as the identity
// already, everything is written again: the last time may have been interrupted.
func (s *Store) UseRenewal() error {
	return s.inStateDir(func(files stateFiles) error {
		r, state, err := s.decide(files)
		if err != nil {
			return err
		}
		if state == NoRenewal {
			return fmt.Errorf("%s: %w", PendingFile, fs.ErrNotExist)
		}
		return s.write(files, r.core, r.key, r.cred, r.parsed, true)
	})
}

// DropRenewal removes the file of a renewal that is the identity in use.
func (s *Store) DropRenewal() error {
	return s.inStateDir(func(files stateFiles) error {
		_, state, err := s.decide(files)
		if err != nil {
			return err
		}
		if state == RenewalSaved {
			return errors.New("the saved renewal is not used yet")
		}
		return dropSaved(files)
	})
}

// dropSaved removes what is left of a saved renewal.
func dropSaved(files stateFiles) error {
	var errs []error
	for _, name := range []string{PendingFile, DamagedFile} {
		if err := files.Remove(name); !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
