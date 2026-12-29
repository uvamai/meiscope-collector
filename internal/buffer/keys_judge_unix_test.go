//go:build !windows

package buffer

import (
	"bytes"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/fsutil/powerloss"
)

// looseFile reports its mode as world-readable, which openPrivate refuses.
type looseFile struct{ fsutil.File }

func (f looseFile) Stat() (fs.FileInfo, error) {
	fi, err := f.File.Stat()
	if err != nil {
		return nil, err
	}
	return looseInfo{fi}, nil
}

type looseInfo struct{ fs.FileInfo }

func (l looseInfo) Mode() fs.FileMode { return 0o644 }

// looseKeyDisk is a powerloss.Disk on which the key file with number loose is
// reported as world-readable, so it is not a private file.
type looseKeyDisk struct {
	*powerloss.Disk
	loose uint32
}

func (d *looseKeyDisk) OpenFile(name string, flag int, perm fs.FileMode) (fsutil.File, error) {
	f, err := d.Disk.OpenFile(name, flag, perm)
	if err != nil {
		return nil, err
	}
	if n, ok := keyNumberOf(filepath.Base(name)); ok && n == d.loose {
		return looseFile{f}, nil
	}
	return f, nil
}

func keyNumberOf(name string) (uint32, bool) {
	if !strings.HasPrefix(name, keyPrefix) {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimPrefix(name, keyPrefix), 10, 32)
	return uint32(n), err == nil && n > 0
}

// TestNewKeyJudgedWhenMade: a key is judged as soon as it is made. One that is
// not a private file is removed right away, before anything is written under it.
func TestNewKeyJudgedWhenMade(t *testing.T) {
	d := &looseKeyDisk{Disk: powerloss.New(), loose: 1}
	if err := fsutil.MkdirAll(d, dirOnDisk, 0o700); err != nil {
		t.Fatal(err)
	}
	b := &Buffer{
		opts: Options{Dir: dirOnDisk, Clock: newClock()},
		fs:   d, keys: map[uint32]key{}, named: map[uint32]bool{},
	}
	err := b.newKey()
	if err == nil || !strings.Contains(err.Error(), "mode is") {
		t.Fatalf("newKey: %v", err)
	}
	if _, there := d.Files()[dirOnDisk+"/key-1"]; there {
		t.Fatal("the refused key was left behind")
	}
}

// TestRekeyJudgesTheNewKey: the key made by Rekey is judged too; a refused one
// is removed and the previous key stays.
func TestRekeyJudgesTheNewKey(t *testing.T) {
	d := &looseKeyDisk{Disk: powerloss.New()}
	o := ownKeys(d.Disk, newClock(), &bytes.Buffer{})
	o.fs = d
	b, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Enqueue(ctx, numbered(0, 2)); err != nil {
		t.Fatal(err)
	}
	d.loose = 2
	if err := b.Rekey(); err == nil || !strings.Contains(err.Error(), "mode is") {
		t.Fatalf("Rekey: %v", err)
	}
	if k := keysOn(d.Disk); !slices.Equal(k, []string{"key-1"}) {
		t.Fatalf("keys %v", k)
	}
}
