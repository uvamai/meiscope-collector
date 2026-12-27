package identity

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"time"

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

func readMarkBlock(dir string) ([]byte, error) {
	raw, _, err := statedir.ReadFile(filepath.Join(dir, identityFile), statedir.MaxSetup)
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
	var v struct {
		Version int       `json:"version"`
		KeyID   string    `json:"key_id"`
		Since   time.Time `json:"since"`
	}
	if json.Unmarshal(b.Bytes, &v) != nil || v.Version != markVersion || !markKeyID.MatchString(v.KeyID) || v.Since.IsZero() {
		return Mark{}, false, ErrMark
	}
	return Mark{KeyID: v.KeyID, Since: v.Since}, true, nil
}
