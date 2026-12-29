package winsec

import (
	"errors"
	"io/fs"
)

// EntryKind is what an entry of an open directory is.
type EntryKind int

// The kinds.
const (
	// EntryLink is a link of any kind: it is removed as a link and never entered.
	EntryLink EntryKind = iota
	// EntryDir is a directory: it is emptied through its own handle.
	EntryDir
	// EntryFile is a plain file.
	EntryFile
)

// Remover removes the entries of one open directory, by handle and never by
// path. Every entry is opened relative to this directory, and a link is never
// entered.
type Remover interface {
	// Entries lists the names of the open directory.
	Entries() ([]string, error)
	// Open opens name in the open directory without following a link and
	// returns its kind. For a directory it also returns the Remover of that
	// directory, which is then open.
	Open(name string) (EntryKind, Remover, error)
	// Remove removes the entry name of the open directory itself, whatever its
	// name is now.
	Remove(name string) error
	// Close gives the open directory back.
	Close() error
}

// RemoveTree removes name and, when it is a directory, everything in it,
// through rm. A link is removed as a link and never entered, and a directory
// is emptied through its own handle. What cannot be removed is given to
// report, and the removal goes on. What is not there is no failure.
func RemoveTree(rm Remover, name string, report func(error)) {
	kind, sub, err := rm.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		report(err)
		return
	}
	if kind != EntryDir {
		if err := rm.Remove(name); err != nil {
			report(err)
		}
		return
	}
	if entries, err := sub.Entries(); err != nil {
		report(err)
	} else {
		for _, e := range entries {
			RemoveTree(sub, e, report)
		}
	}
	_ = sub.Close()
	if err := rm.Remove(name); err != nil {
		report(err)
	}
}
