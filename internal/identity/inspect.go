package identity

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/uvamai/meiscope-collector/internal/statedir"
)

// Info is what an identity says about its collector. It holds nothing to
// connect with. On a packaged install the service's user can write the texts:
// a command of root that prints them must quote them.
type Info struct {
	CollectorID string
	CoreURL     string
	NotAfter    time.Time
}

// Inspect reads the identity in dir for a command that shows or changes how
// the collector is set up. It never connects anywhere.
//
// It differs from Load in one case only: root may look at an identity in a
// directory that belongs to another user, as the state directory of the
// packaged service does. The files then have to be that user's or root's, and
// are opened under the rules of statedir. Load refuses that, and has to: root
// would otherwise trust a CA and a core that another user can change.
func Inspect(dir string) (Info, error) {
	s, err := inspect(dir)
	if err != nil {
		return Info{}, err
	}
	return Info{CollectorID: s.CollectorID(), CoreURL: s.CoreURL(), NotAfter: s.NotAfter()}, nil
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
		if name == identityFile && errors.Is(err, fs.ErrNotExist) {
			return nil, noIdentity(dir)
		}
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
