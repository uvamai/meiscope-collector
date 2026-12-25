package buffer

import "io/fs"

// checksPrivate is false: the mode says nothing about access on Windows, and
// a directory cannot be synced there. So Open refuses Options.OwnKeys, and
// privateFile is never asked.
const checksPrivate = false

func privateFile(fs.FileInfo) bool { return false }
