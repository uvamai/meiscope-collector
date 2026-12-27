package statedir

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
)

// Limits for files that commands read.
const (
	MaxSetup = 1 << 20  // credentials and settings
	MaxFile  = 16 << 20 // everything else
)

// ReadFile returns the content of the file path, which a person or a setting
// names, and its mode. The file has at most limit bytes. It is for commands
// that may run as root: the rules of Dir hold for the directory the file is
// in, whoever that belongs to.
//
// A link in place of the file is followed only from a directory that nobody
// but the caller can change, and what it leads to is checked in the same way.
// Errors name the file and what is wrong, never any of the content.
func ReadFile(path string, limit int64) ([]byte, fs.FileMode, error) {
	at, err := filepath.Abs(path)
	if err != nil {
		return nil, 0, err
	}
	for range 40 {
		b, mode, next, err := readOrFollow(at, limit)
		if err != nil || next == "" {
			return b, mode, err
		}
		at = next
	}
	return nil, 0, fmt.Errorf("%s: %w: too many links", path, ErrRefused)
}

func readOrFollow(path string, limit int64) (_ []byte, _ fs.FileMode, next string, _ error) {
	d, err := Open(filepath.Dir(path))
	if err != nil {
		return nil, 0, "", err
	}
	defer func() { _ = d.Close() }()
	name := filepath.Base(path)
	if !d.strict {
		to, err := d.root.Readlink(name)
		if err == nil {
			if !filepath.IsAbs(to) {
				// Not joined as text: a directory on the way may be a link.
				dir, err := filepath.EvalSymlinks(d.root.Name())
				if err != nil {
					return nil, 0, "", err
				}
				to = filepath.Join(dir, to)
			}
			return nil, 0, to, nil
		}
	}
	b, mode, err := d.Read(name, limit)
	var pe *fs.PathError
	if errors.As(err, &pe) && pe.Path == name {
		err = &fs.PathError{Op: pe.Op, Path: path, Err: pe.Err} // the whole name
	}
	return b, mode, "", err
}
