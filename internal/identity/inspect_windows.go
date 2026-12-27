package identity

import "github.com/uvamai/meiscope-collector/internal/statedir"

// inspect is Load: package statedir lets an administrator read the files of the
// service, and refuses those in which others have a right.
func inspect(dir string) (*Store, error) { return Load(dir) }

// readIdentityFile reads identity.pem for its mark, as a file of the state
// directory, which the service may change. statedir.ReadFile is for a file that
// a person names, and refuses that.
func readIdentityFile(dir string) ([]byte, error) {
	d, err := statedir.Open(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }()
	b, _, err := d.Read(identityFile, statedir.MaxSetup)
	return b, err
}
