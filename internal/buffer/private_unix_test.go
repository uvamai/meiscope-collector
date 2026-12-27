//go:build !windows

package buffer

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
)

// foreign shows every file as one of another user.
type foreign struct{ fsutil.OS }

type foreignFile struct{ fsutil.File }

type foreignInfo struct{ fs.FileInfo }

func (f foreign) OpenFile(name string, flag int, perm fs.FileMode) (fsutil.File, error) {
	file, err := f.OS.OpenFile(name, flag, perm)
	return foreignFile{file}, err
}

func (f foreignFile) Stat() (fs.FileInfo, error) {
	fi, err := f.File.Stat()
	return foreignInfo{fi}, err
}

func (i foreignInfo) Sys() any {
	st := *i.FileInfo.Sys().(*syscall.Stat_t)
	st.Uid++
	return &st
}

func TestKeyFileOfAnotherUser(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key-1")
	if err := os.WriteFile(path, make([]byte, KeySize), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := openPrivate(fsutil.OS{}, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := openPrivate(foreign{}, path); err == nil || !strings.Contains(err.Error(), "belongs to another user") {
		t.Fatal(errors.Join(errors.New("accepted, or for another reason"), err))
	}
}
