package egress

import (
	"errors"
	"fmt"

	"github.com/uvamai/meiscope-collector/internal/statedir"
)

// readBundle refuses a file that others than the system, administrators and the
// user who runs the program can change: it says whom the collector trusts.
func readBundle(path string) ([]byte, error) {
	b, _, err := statedir.ReadFile(path, statedir.MaxFile)
	if errors.Is(err, statedir.ErrRefused) {
		return nil, fmt.Errorf("%w. It says whom the collector trusts, so only administrators may be able to change it: check its content, keep it in a folder that only administrators can change, and make them its owner (icacls \"%s\" /setowner *S-1-5-32-544)", err, path)
	}
	return b, err
}
