package buffer

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/statedir"
)

const privateMeans = "beside SYSTEM and Administrators"

// openPrivate opens a key file that nobody but this user, SYSTEM and
// Administrators has any right to, and that is no link and has no other name.
func openPrivate(fsys fsutil.FS, path string) (fsutil.File, error) {
	if _, ok := fsys.(fsutil.OS); !ok { // the disk of a test, without rights
		return fsys.OpenFile(path, os.O_RDONLY, 0)
	}
	d, err := statedir.Open(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }() // the file stays open
	f, err := d.OpenFile(filepath.Base(path), os.O_RDONLY, 0)
	if errors.Is(err, statedir.ErrRefused) {
		return nil, notPrivate(path, err)
	}
	return f, err
}
