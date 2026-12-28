package identity

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/statedir"
)

// Mark in identity.pem says that this collector is set up for metadata-only
// mode. It is no secret. It is in this file so that whoever has the identity
// has the mark too, and because a version that does not know the mark refuses
// the whole file instead of sending host names.
type Mark struct {
	KeyID string    // the ID of the key that host names are hashed with
	Since time.Time // when the mode was set up
}

const (
	markType    = "MEISCOPE METADATA-ONLY MODE" // the PEM block
	markWord    = "MEISCOPE"                    // in no other line of the file
	markVersion = 1
)

// ErrMark is returned for a mark that cannot be read. Nobody can say then in
// which form observations are to be sent.
var ErrMark = errors.New("the mark of metadata-only mode in " + identityFile + " is damaged, or a newer version wrote it")

var markKeyID = regexp.MustCompile(`^[a-z2-7]{16}$`)

// ReadMark reads the mark in dir from the disk, and reports whether there is
// one. A command can set the mark up while the service waits for
// statedir.PrivacyLock, so the answer holds only for a caller with that lock.
func ReadMark(dir string) (m Mark, marked bool, err error) {
	block, err := readMarkBlock(dir)
	if err != nil {
		return Mark{}, false, err
	}
	return parseMark(block)
}

// ErrOtherMark is returned for a mark that names another key than the caller
// knows.
var ErrOtherMark = errors.New("this collector is set up for metadata-only mode with another key")

// SetMark puts the mark for the key keyID into identity.pem in dir, or keeps the
// one that is there for the same key, and returns it. Everything else in the file
// stays as it is. The caller holds statedir.PrivacyLock alone.
func SetMark(dir, keyID string, since time.Time) (Mark, error) {
	want := newMark(keyID, since)
	block, err := want.block()
	if err != nil {
		return Mark{}, err
	}
	err = rewrite(dir, func(raw []byte, now Mark, marked bool) ([]byte, error) {
		switch {
		case marked && now.KeyID != keyID:
			return nil, ErrOtherMark
		case marked:
			want = now // written again: the last time may not have reached the disk
			return raw, nil
		}
		return withMark(raw, block, want)
	})
	if err != nil {
		return Mark{}, err
	}
	return want, nil
}

// ChangeMark replaces the mark for the key from by one for the key to. Another
// mark, or none, is ErrOtherMark. Otherwise it is as SetMark.
func ChangeMark(dir, from, to string, since time.Time) error {
	want := newMark(to, since)
	block, err := want.block()
	if err != nil {
		return err
	}
	return rewrite(dir, func(raw []byte, now Mark, marked bool) ([]byte, error) {
		if !marked || now.KeyID != from {
			return nil, ErrOtherMark
		}
		raw, err := withoutMark(raw)
		if err != nil {
			return nil, err
		}
		return withMark(raw, block, want)
	})
}

// RemoveMark takes the mark for the key from out of the file. Another mark, or
// none, is ErrOtherMark. Otherwise it is as SetMark.
func RemoveMark(dir, from string) error {
	return rewrite(dir, func(raw []byte, now Mark, marked bool) ([]byte, error) {
		if !marked || now.KeyID != from {
			return nil, ErrOtherMark
		}
		return withoutMark(raw)
	})
}

// rewrite replaces identity.pem in dir by what edit makes of its content and of
// the mark in it. A mark that cannot be read is an error.
//
// The file is read and written under LockFile: a renewal does not take
// PrivacyLock, and writes the same file.
func rewrite(dir string, edit func(raw []byte, now Mark, marked bool) ([]byte, error)) error {
	root, err := statedir.OpenRoot(dir, false)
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
	raw, _, err := files.Read(identityFile, statedir.MaxSetup)
	if err != nil {
		return fmt.Errorf("%s: %w", identityFile, err)
	}
	now, marked, err := parseMark(markBlock(raw))
	if err != nil {
		return err
	}
	if raw, err = edit(raw, now, marked); err != nil {
		return err
	}
	_ = clean(files.Dir) // as in write
	return fsutil.Replace(files, identityFile, raw)
}

// withMark returns raw with the block of the mark want behind it.
func withMark(raw, block []byte, want Mark) ([]byte, error) {
	raw = slices.Concat(raw, block)
	if now, _, err := parseMark(markBlock(raw)); err != nil || now != want {
		return nil, fmt.Errorf("%s: %w", identityFile, ErrMark) // the text before it runs into the mark
	}
	return raw, nil
}

// withoutMark returns raw, which has one good mark, without the lines of the
// mark. The line ends can be those of an editor on Windows.
func withoutMark(raw []byte) ([]byte, error) {
	begin := bytes.Index(raw, []byte("-----BEGIN "+markType+"-----"))
	end := bytes.Index(raw, []byte("-----END "+markType+"-----"))
	if begin < 0 || end < begin {
		return nil, fmt.Errorf("%s: %w", identityFile, ErrMark)
	}
	_, after, _ := bytes.Cut(raw[end:], []byte("\n"))
	raw = slices.Concat(raw[:begin], after)
	if len(markBlock(raw)) != 0 {
		return nil, fmt.Errorf("%s: %w", identityFile, ErrMark)
	}
	return raw, nil
}

func newMark(keyID string, since time.Time) Mark {
	return Mark{KeyID: keyID, Since: since.UTC().Truncate(time.Second)}
}

// markContent is the JSON in the block.
type markContent struct {
	Version int       `json:"version"`
	KeyID   string    `json:"key_id"`
	Since   time.Time `json:"since"`
}

// block returns the PEM block of the mark.
func (m Mark) block() ([]byte, error) {
	b, err := json.Marshal(markContent{markVersion, m.KeyID, m.Since})
	if err != nil {
		return nil, err
	}
	block := pem.EncodeToMemory(&pem.Block{Type: markType, Bytes: b})
	if _, _, err := parseMark(block); err != nil {
		return nil, errors.New("a mark needs the id of a hostname key and a time")
	}
	return block, nil
}

func readMarkBlock(dir string) ([]byte, error) {
	raw, err := readIdentityFile(dir)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", identityFile, err)
	}
	return markBlock(raw), nil
}

// markBlock returns the mark in the content of identity.pem as it is there,
// also one that parseMark refuses, or nothing. pem.Decode passes over a
// damaged block without a word. The rest of such a mark is replaced by an
// empty block, so that it stays a mark, and a damaged one.
func markBlock(raw []byte) []byte {
	var out []byte
	names := 0
	for rest := raw; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type == markType {
			out = append(out, pem.EncodeToMemory(b)...)
			names += 2 // at its begin and at its end
		}
	}
	if bytes.Count(raw, []byte(markWord)) != names {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: markType})...)
	}
	return out
}

func parseMark(block []byte) (Mark, bool, error) {
	if len(block) == 0 {
		return Mark{}, false, nil
	}
	b, rest := pem.Decode(block)
	if b == nil || len(rest) != 0 {
		return Mark{}, false, ErrMark
	}
	var v markContent
	if json.Unmarshal(b.Bytes, &v) != nil || v.Version != markVersion || !markKeyID.MatchString(v.KeyID) || v.Since.IsZero() {
		return Mark{}, false, ErrMark
	}
	return Mark{KeyID: v.KeyID, Since: v.Since}, true, nil
}
