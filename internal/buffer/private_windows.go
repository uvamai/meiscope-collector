package buffer

import "io/fs"

// privateFile is not checked here: the mode says nothing about access on
// Windows, and no collector that keeps its own keys runs there.
func privateFile(fs.FileInfo) bool { return true }
