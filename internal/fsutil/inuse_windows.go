package fsutil

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

// maxInUse is how long an operation waits for others to close a file: a virus
// scanner, or a reader that is about to end.
const maxInUse = 3 * time.Second

// WhileInUse repeats do while somebody has the file open. Windows says
// "access denied" too when a file that is open cannot be replaced.
func WhileInUse(do func() error) error {
	for end := time.Now().Add(maxInUse); ; time.Sleep(20 * time.Millisecond) {
		err := do()
		if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) && !errors.Is(err, windows.ERROR_ACCESS_DENIED) || time.Now().After(end) {
			return err
		}
	}
}

// ReadFile is os.ReadFile for a file that another process may replace
// meanwhile. Opened through a Root, the file can be replaced while it is read.
func ReadFile(path string) (b []byte, err error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	err = WhileInUse(func() (err error) { b, err = root.ReadFile(filepath.Base(path)); return err })
	return b, err
}
