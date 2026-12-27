package identity

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/uvamai/meiscope-collector/internal/statedir"
)

// DefaultDir is the state directory when MEISCOPE_STATE_DIR is unset. The
// system is asked for its place: a user can set the variable ProgramData.
func DefaultDir() string {
	data, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return `\\.\NUL` // no directory, so everything that needs one stops
	}
	return filepath.Join(data, "Meiscope Collector", "state")
}

// ownerOnly does nothing: package statedir has refused a directory in which
// others have any right.
func ownerOnly(*os.Root) error { return nil }

// openToLoad opens the state directory. Each file is checked when it is read:
// nobody but the system, administrators and the collector may have any right.
func openToLoad(dir string) (read func(name string) ([]byte, error), done func(), err error) {
	d, err := statedir.Open(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, notEnrolled(dir)
	}
	if err != nil {
		return nil, nil, err
	}
	return func(name string) ([]byte, error) {
		b, _, err := d.Read(name, statedir.MaxSetup)
		return b, err
	}, func() { _ = d.Close() }, nil
}
