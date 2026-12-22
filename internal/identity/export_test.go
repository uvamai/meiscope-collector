package identity

import "os"

// OnRename has every rename that gives an identity file its final name
// followed by a call of after, with the directory handle and that name, until
// the returned function is called. Tests that use it must not run in
// parallel.
func OnRename(after func(root *os.Root, name string)) (restore func()) {
	renameIn = func(root *os.Root, oldname, newname string) error {
		if err := root.Rename(oldname, newname); err != nil {
			return err
		}
		after(root, newname)
		return nil
	}
	return func() { renameIn = (*os.Root).Rename }
}
