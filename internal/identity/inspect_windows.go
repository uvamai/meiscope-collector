package identity

// inspect is Load: package statedir lets an administrator read the files of the
// service, and refuses those in which others have a right.
func inspect(dir string) (*Store, error) { return Load(dir) }
