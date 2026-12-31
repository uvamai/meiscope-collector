package fsutil

// CheckPrivateDir does nothing on Windows: the installer sets the state
// directory's access list (only SYSTEM, administrators and the service), and
// the files in it are read without following links. A check of the access
// list itself is not made here.
func CheckPrivateDir(string) error { return nil }
