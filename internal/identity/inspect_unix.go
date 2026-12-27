//go:build !windows

package identity

import (
	"fmt"
	"os"

	"github.com/uvamai/meiscope-collector/internal/statedir"
)

func inspect(dir string) (*Store, error) {
	if os.Geteuid() != 0 {
		return Load(dir)
	}
	root, err := statedir.OpenRoot(dir, false)
	if err != nil {
		return nil, fmt.Errorf("state directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	st, err := root.Stat(".")
	if err != nil {
		return nil, fmt.Errorf("state directory: %w", err)
	}
	if uid, ok := fileOwner(st); !ok || uid == 0 {
		return Load(dir)
	}
	if m := st.Mode().Perm(); m&denyOthersWrite != 0 {
		return nil, fmt.Errorf("%s has mode %v, which lets other users change it; run chmod 0700 on it", dir, m)
	}
	files, err := statedir.New(root)
	if err != nil {
		return nil, fmt.Errorf("state directory: %w", err)
	}
	return parse(dir, func(name string) ([]byte, error) {
		b, mode, err := files.Read(name, statedir.MaxSetup)
		if err != nil {
			return nil, err
		}
		deny := denyOthersWrite
		if name == identityFile {
			deny = denyOthersAny
		}
		if m := mode.Perm(); m&deny != 0 {
			return nil, fmt.Errorf("%s in %s has mode %v, which is open to other users; run chmod 0600 on it", name, dir, m)
		}
		return b, nil
	})
}
