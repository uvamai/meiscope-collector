package egress

import "github.com/uvamai/meiscope-collector/internal/statedir"

// readBundle refuses a file that others than the system, administrators and the
// user who runs the program can change: it says whom the collector trusts.
func readBundle(path string) ([]byte, error) {
	b, _, err := statedir.ReadFile(path, statedir.MaxFile)
	return b, err
}
