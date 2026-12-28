package main

import (
	"errors"
	"os"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/winsec"
)

var errKeyFilePlace = plain("the file must be in a folder on a fixed drive of this machine, not directly on the drive, without a link in its path, and with a plain name")

func openDirOfUser(dir, name string) (*os.Root, error) {
	if !winsec.PlainName(name) {
		return nil, errKeyFilePlace
	}
	root, err := winsec.OpenDir(dir)
	if errors.Is(err, winsec.ErrRefused) {
		return nil, errors.Join(errKeyFilePlace, err)
	}
	return root, err
}

func createPrivate(root *os.Root, name string) (*os.File, error) {
	f, err := winsec.CreatePrivate(root, name)
	if errors.Is(err, winsec.ErrRefused) {
		return nil, errors.Join(errKeyFileOpen, err)
	}
	return f, err
}

func linkPrivate(root *os.Root, from, to string) error { return winsec.RenameNew(root, from, to) }

// SyncName implements fsutil.NameSyncer.
func (d *keyDir) SyncName(name string) error {
	f, err := d.root.OpenFile(name, os.O_RDWR, 0)
	return fsutil.FlushName(f, err, d.root.Name())
}
