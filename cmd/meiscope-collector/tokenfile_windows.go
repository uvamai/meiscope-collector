package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/uvamai/meiscope-collector/internal/winsec"
)

// tokenFile is a --token-file that passed the checks. It is read, overwritten
// and removed through the one handle that was checked.
type tokenFile struct {
	path string
	f    *os.File
}

// openTokenFile opens path and refuses a link, a file with a second name, and
// one that anybody except the user running enrol, the administrators and the
// system can change, or that others can read. A refused file stays as it is.
func openTokenFile(path string) (*tokenFile, error) {
	f, err := winsec.OpenPrivate(path)
	if errors.Is(err, winsec.ErrPlace) {
		return nil, fmt.Errorf("--token-file %w: copy it to a folder of your own on this machine, or give the code with --token-file - (standard input)", err)
	}
	if errors.Is(err, winsec.ErrRefused) {
		return nil, fmt.Errorf("--token-file %w: the code in it may be exposed, so ask for a new one and give it with --token-file - (standard input)", err)
	}
	if err != nil {
		return nil, fmt.Errorf("read --token-file: %w", err)
	}
	return &tokenFile{path: path, f: f}, nil
}

// wipe overwrites the checked file with zeros and removes it, whatever its
// name is now. It is gone when the file is closed.
func (t *tokenFile) wipe() error { return winsec.Erase(t.f) }
