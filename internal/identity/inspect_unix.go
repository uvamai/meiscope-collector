//go:build !windows

package identity

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/uvamai/meiscope-collector/internal/statedir"
)

// readIdentityFile reads identity.pem for its mark. A command of root may do so
// in the state directory of the service, under the rules of statedir.
func readIdentityFile(dir string) ([]byte, error) {
	b, _, err := statedir.ReadFile(filepath.Join(dir, identityFile), statedir.MaxSetup)
	return b, err
}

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
