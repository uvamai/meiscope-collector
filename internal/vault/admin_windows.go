package vault

import (
	"errors"
	"fmt"
	"os"

	"github.com/uvamai/meiscope-collector/internal/winsec"
)

// openAdmin opens a file that only the system, the administrators and the user
// who runs the command can change.
func openAdmin(path string) (*os.File, error) {
	f, err := winsec.OpenTrusted(path)
	if errors.Is(err, winsec.ErrPlace) {
		return nil, fmt.Errorf("%w: copy it to a folder on this machine that only administrators can change", err)
	}
	if errors.Is(err, winsec.ErrRefused) {
		return nil, fmt.Errorf("%w: it says where the sign-in secret is sent. Check its content, and keep it in a file that only administrators can change", err)
	}
	return f, err
}
