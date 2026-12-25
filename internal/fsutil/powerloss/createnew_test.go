package powerloss

import (
	"errors"
	"io/fs"
	"math/rand/v2"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
)

// TestCreateNew: at whatever operation the power goes, the file is whole or
// not there, and it is there once CreateNew has said so. An older file stays.
func TestCreateNew(t *testing.T) {
	const old, text = "older content", "the whole content"
	for _, before := range []string{"", old} {
		finished := false
		for op := 1; !finished; op++ {
			for seed := range uint64(200) {
				d := New()
				if before != "" {
					d.Put("/f", []byte(before))
				}
				d.LoseAt(op)
				err := fsutil.CreateNew(d, "/f", []byte(text))
				if before != "" && !errors.Is(err, fs.ErrExist) && !errors.Is(err, ErrPower) {
					t.Fatalf("over an older file: %v", err)
				}
				finished = !d.Lost()
				got, there := d.After(rand.New(rand.NewPCG(seed, uint64(op)))).Files()["/f"] //nolint:gosec // a test
				if before != "" && string(got) != before {
					t.Fatalf("operation %d: the older file is %q", op, got)
				}
				if before == "" && (there && string(got) != text || !there && err == nil) {
					t.Fatalf("operation %d: %q, there %v, error %v", op, got, there, err)
				}
			}
		}
	}
}
