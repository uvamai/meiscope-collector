package vault

import "io/fs"

const nonblock = 0

// onlyAdmin checks nothing on Windows: a file has no owner and mode there that
// Go could tell.
func onlyAdmin(string, fs.FileInfo) error { return nil }
