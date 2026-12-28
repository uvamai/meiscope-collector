//go:build !windows

package fsutil

import "os"

// NamesCanBeLost says whether a power loss within seconds can take back a new
// or replaced file although every call reported success.
const NamesCanBeLost = false

// fsyncDir makes the entries of dir durable.
func fsyncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- dir is the caller's own state directory
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
