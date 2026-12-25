package vault

import (
	"fmt"

	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/fsutil"
)

// Apply installs the setup text, which lists names, in the state directory and
// marks these names in the credential file, where their values are removed.
//
// The setup comes first. If the program or the power stops between the two
// steps, the names are in both places or not marked yet: they fail or come from
// the vault, never from the file, and the same command finishes the work. No
// value is lost before the setup is there.
func Apply(state fsutil.FS, file *credential.Locked, text []byte, names []string) error {
	if err := fsutil.Replace(state, FileName, text); err != nil {
		return err
	}
	if err := file.SetVaultNames(names); err != nil {
		return fmt.Errorf("the vault setup is written, but the credential file is not changed yet; run the command again: %w", err)
	}
	return nil
}

// Remove takes the setup away and then the mark, each if it is there. In
// between, the names fail; the same command finishes the work.
func Remove(state fsutil.FS, file *credential.Locked, installed, marked bool) error {
	if installed {
		if err := state.Remove(FileName); err != nil {
			return err
		}
		if err := state.SyncDir("."); err != nil {
			return fmt.Errorf("sync the state directory: %w", err)
		}
	}
	if marked {
		return file.SetVaultNames(nil)
	}
	return nil
}
