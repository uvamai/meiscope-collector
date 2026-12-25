//go:build !windows

package buffer

import (
	"io/fs"
	"os"
	"syscall"
)

// checksPrivate says that privateFile can tell who may read a file.
const checksPrivate = true

// privateFile says whether only this user can read the file and no other name
// leads to it.
func privateFile(fi fs.FileInfo) bool {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && (int(st.Uid) != os.Geteuid() || st.Nlink != 1) {
		return false
	}
	return fi.Mode().Perm() == 0o600
}
