//go:build !windows

package vault

import (
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"syscall"

	"github.com/uvamai/meiscope-collector/internal/advice"
)

const nonblock = syscall.O_NONBLOCK

// onlyAdmin refuses a file that somebody other than root or the user who runs
// the command can change.
func onlyAdmin(path string, st fs.FileInfo) error {
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: cannot read its owner", path)
	}
	if uid := int(s.Uid); uid != 0 && uid != os.Geteuid() {
		return fmt.Errorf("%s belongs to uid %d, who could change it: it says where the sign-in secret is sent. Check its content, then run: chown %d %s", path, uid, os.Geteuid(), path)
	}
	if st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s can be changed by group or others (mode %04o): it says where the sign-in secret is sent. Check its content, then %s", path, st.Mode().Perm(), advice.FileRights(runtime.GOOS, "run: chmod go-w "+path))
	}
	return nil
}
