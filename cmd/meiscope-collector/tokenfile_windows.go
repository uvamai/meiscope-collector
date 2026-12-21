//go:build windows

package main

import "os"

// openNoFollow opens path. Windows has no O_NOFOLLOW; the callers' os.SameFile
// checks still bind the wipe to the checked file.
func openNoFollow(path string, flag int) (*os.File, error) {
	return os.OpenFile(path, flag, 0) //nolint:gosec // the operator's --token-file; os.SameFile in the callers binds it to the checked file
}

// checkOwner does not check ownership on Windows (no POSIX owner or mode;
// the collector packages are Linux only).
func checkOwner(string, os.FileInfo) error { return nil }
