package identity

import "os"

// OnRename has every rename that gives an identity file its final name
// followed by a call of after, with the directory handle and that name, until
// the returned function is called. Tests that use it must not run in
// parallel.
func OnRename(after func(root *os.Root, name string)) (restore func()) {
	prev := renameIn
	renameIn = func(root *os.Root, oldname, newname string) error {
		if err := prev(root, oldname, newname); err != nil {
			return err
		}
		after(root, newname)
		return nil
	}
	return func() { renameIn = prev }
}

// OnOpen has Save call f with the directory handle right after it opened the
// state directory, until the returned function is called. Tests that use it
// must not run in parallel.
func OnOpen(f func(root *os.Root)) (restore func()) {
	prev := opened
	opened = func(root *os.Root) {
		prev(root)
		f(root)
	}
	return func() { opened = prev }
}
