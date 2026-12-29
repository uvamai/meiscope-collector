package settings

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/uvamai/meiscope-collector/internal/advice"
	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/winsec"
)

// Load reads the settings file in dir, the folder of the collector in
// ProgramData. Only administrators may be able to change the folder and the file,
// and the service only reads them. Without the file there are no settings; when
// it cannot be read, that is an error.
func Load(dir string) (func(name string) string, error) {
	root, err := winsec.OpenRoot(dir, winsec.ServiceReads)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("the collector is not installed on this machine: %w", err)
	case errors.Is(err, fs.ErrPermission):
		return nil, fmt.Errorf("the settings cannot be read: %w. Run the command %s", err, advice.Elevate("windows"))
	case err != nil:
		return nil, fmt.Errorf("the folder of the settings: %w", err)
	}
	defer func() { _ = root.Close() }()
	path := filepath.Join(dir, File)
	var f *os.File
	err = fsutil.WhileInUse(func() (err error) { f, err = winsec.Open(root, File, winsec.ServiceReads); return err })
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Parse(strings.NewReader(""))
	case errors.Is(err, winsec.ErrRefused):
		return nil, fmt.Errorf("the settings file: %w. Only administrators may be able to change it. Check its content, then run in a PowerShell window opened as administrator: icacls \"%s\" /setowner *S-1-5-32-544 and then: icacls \"%s\" /reset", err, path, path)
	case err != nil:
		return nil, fmt.Errorf("the settings file cannot be read: %w", err)
	}
	defer func() { _ = f.Close() }()
	get, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return get, nil
}
