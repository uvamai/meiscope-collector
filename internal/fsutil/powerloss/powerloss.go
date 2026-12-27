// Package powerloss is a file system in memory for tests that forgets, at a
// simulated power loss, what was not synced. Killing a process does not lose
// such data, so only this shows a missing sync.
//
// What a loss leaves is as unkind as POSIX allows: of a file, the content at its
// last Sync plus any part of what was written later, cut short or, from a
// sector of 512 bytes on, filled with zeros; of a directory, for each name on its own, any state it had since the
// last SyncDir.
package powerloss

import (
	"errors"
	"io"
	"io/fs"
	"math/rand/v2"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
)

// ErrPower is the error of every operation after the loss.
var ErrPower = errors.New("power loss")

type node struct {
	dir          bool
	data, synced []byte
	made         time.Time
	// entries is what a directory holds; past has the earlier states of the
	// names changed since the last SyncDir (nil: no such entry).
	entries map[string]*node
	past    map[string][]*node
}

func newDir() *node { return &node{dir: true, entries: map[string]*node{}, past: map[string][]*node{}} }

func (n *node) set(name string, to *node) {
	n.past[name] = append(n.past[name], n.entries[name])
	if to == nil {
		delete(n.entries, name)
	} else {
		n.entries[name] = to
	}
}

// Disk implements fsutil.FS. Its root exists and is durable. It takes names
// with the separator of the system and gives them, in Files and to Hook, with
// slashes.
type Disk struct {
	// Hook, when set, is asked before each operation: mkdir, create, write,
	// truncate, sync, rename, link, remove and syncdir, which change something, and
	// readdir, open and read. An error makes the operation fail without effect,
	// except ErrLie: one that changes something reports success and does
	// nothing. Hook must not use the Disk.
	Hook func(op, name string) error

	// Now, when set, gives new files their time.
	Now func() time.Time

	mu   sync.Mutex
	root *node
	ops  int
	loss int // the operation at which the power goes; 0: never
	temp int
}

// ErrLie is for Hook.
var ErrLie = errors.New("report success, do nothing")

// New returns an empty disk.
func New() *Disk { return &Disk{root: newDir()} }

// LoseAt lets the power go at the n-th changing operation from now.
func (d *Disk) LoseAt(n int) { d.mu.Lock(); d.loss = d.ops + n; d.mu.Unlock() }

// Lost says whether the power is gone.
func (d *Disk) Lost() bool { d.mu.Lock(); defer d.mu.Unlock(); return d.lost() }

func (d *Disk) lost() bool { return d.loss > 0 && d.ops >= d.loss }

// After returns the disk as the next start finds it.
func (d *Disk) After(r *rand.Rand) *Disk {
	d.mu.Lock()
	defer d.mu.Unlock()
	return &Disk{root: survive(d.root, r, map[*node]*node{})}
}

// survive returns what is left of n. A file with several names stays one file;
// files has the ones done.
func survive(n *node, r *rand.Rand, files map[*node]*node) *node {
	if !n.dir {
		if files[n] == nil {
			files[n] = surviveFile(n, r)
		}
		return files[n]
	}
	out := newDir()
	names := map[string]bool{}
	for name := range n.entries {
		names[name] = true
	}
	for name := range n.past {
		names[name] = true
	}
	sorted := make([]string, 0, len(names))
	for name := range names {
		sorted = append(sorted, name)
	}
	slices.Sort(sorted) // the same seed gives the same loss
	for _, name := range sorted {
		states := append(slices.Clone(n.past[name]), n.entries[name])
		if e := states[r.IntN(len(states))]; e != nil {
			out.entries[name] = survive(e, r, files)
		}
	}
	return out
}

func surviveFile(n *node, r *rand.Rand) *node {
	b := slices.Clone(n.data)
	if slices.Equal(n.data, n.synced) {
		return &node{data: b, synced: b, made: n.made}
	}
	same := 0
	for same < min(len(n.data), len(n.synced)) && n.data[same] == n.synced[same] {
		same++
	}
	cut := same + r.IntN(len(b)-same+1)
	switch r.IntN(4) {
	case 0:
		b = slices.Clone(n.synced)
	case 1:
		b = b[:cut]
	case 2:
		clear(b[min(len(b), (cut+511)/512*512):])
	}
	return &node{data: b, synced: b, made: n.made}
}

// Files returns the content of all files by path.
func (d *Disk) Files() map[string][]byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	m := map[string][]byte{}
	d.root.walk("/", m)
	return m
}

func (n *node) walk(at string, m map[string][]byte) {
	if !n.dir {
		m[at] = slices.Clone(n.data)
	}
	for name, e := range n.entries {
		e.walk(path.Join(at, name), m)
	}
}

// Put makes or replaces a file durably; its directory exists.
func (d *Disk) Put(name string, b []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	b = slices.Clone(b)
	d.find(filepath.Dir(name)).entries[filepath.Base(name)] = &node{data: b, synced: b}
}

// find returns the node at name, or nil.
func (d *Disk) find(name string) *node {
	n := d.root
	for _, p := range strings.Split(filepath.ToSlash(filepath.Clean(name)), "/") {
		if p == "" || p == "." {
			continue
		}
		if n == nil || !n.dir {
			return nil
		}
		n = n.entries[p]
	}
	return n
}

// look is the check before an operation that changes nothing.
func (d *Disk) look(op, name string) error {
	if d.lost() {
		return bad(op, name, ErrPower)
	}
	if d.Hook != nil {
		if err := d.Hook(op, filepath.ToSlash(name)); err != nil {
			return bad(op, name, err)
		}
	}
	return nil
}

func bad(op, name string, err error) error { return &fs.PathError{Op: op, Path: name, Err: err} }

// change runs f as one changing operation.
func (d *Disk) change(op, name string, f func() error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ops++
	if d.lost() {
		return bad(op, name, ErrPower)
	}
	if d.Hook != nil {
		if err := d.Hook(op, filepath.ToSlash(name)); errors.Is(err, ErrLie) {
			return nil
		} else if err != nil {
			return bad(op, name, err)
		}
	}
	return f()
}

// entry changes the entry name of its directory.
func (d *Disk) entry(op, name string, f func(dir *node, base string) error) error {
	return d.change(op, name, func() error {
		dir := d.find(filepath.Dir(name))
		if dir == nil {
			return bad(op, name, fs.ErrNotExist)
		}
		return f(dir, filepath.Base(name))
	})
}

// Mkdir implements fsutil.FS.
func (d *Disk) Mkdir(name string, _ fs.FileMode) error {
	return d.entry("mkdir", name, func(dir *node, base string) error {
		if dir.entries[base] != nil {
			return bad("mkdir", name, fs.ErrExist)
		}
		dir.set(base, newDir())
		return nil
	})
}

// ReadDir implements fsutil.FS.
func (d *Disk) ReadDir(name string) ([]fs.DirEntry, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.look("readdir", name); err != nil {
		return nil, err
	}
	n := d.find(name)
	if n == nil {
		return nil, bad("readdir", name, fs.ErrNotExist)
	}
	var out []fs.DirEntry
	for base, e := range n.entries {
		out = append(out, fs.FileInfoToDirEntry(info{base, e}))
	}
	slices.SortFunc(out, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return out, nil
}

// OpenFile implements fsutil.FS for files that exist.
func (d *Disk) OpenFile(name string, _ int, _ fs.FileMode) (fsutil.File, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.look("open", name); err != nil {
		return nil, err
	}
	n := d.find(name)
	if n == nil {
		return nil, bad("open", name, fs.ErrNotExist)
	}
	return &file{d, n, name}, nil
}

// CreateTemp implements fsutil.FS.
func (d *Disk) CreateTemp(dir, pattern string) (fsutil.File, string, error) {
	d.mu.Lock()
	d.temp++
	name := filepath.Join(dir, strings.Replace(pattern, "*", strconv.Itoa(d.temp), 1))
	d.mu.Unlock()
	n := &node{}
	if d.Now != nil {
		n.made = d.Now()
	}
	err := d.entry("create", name, func(dir *node, base string) error { dir.set(base, n); return nil })
	if err != nil {
		return nil, "", err
	}
	return &file{d, n, name}, name, nil
}

// Rename implements fsutil.FS within one or between two directories.
func (d *Disk) Rename(from, to string) error {
	return d.entry("rename", to, func(dir *node, base string) error {
		src := d.find(filepath.Dir(from))
		if src == nil || src.entries[filepath.Base(from)] == nil {
			return bad("rename", from, fs.ErrNotExist)
		}
		dir.set(base, src.entries[filepath.Base(from)])
		src.set(filepath.Base(from), nil)
		return nil
	})
}

// SameFile is that of fsutil.OS.
func (d *Disk) SameFile(a, b fs.FileInfo) bool {
	x, _ := a.(info)
	y, _ := b.(info)
	return x.n != nil && x.n == y.n
}

// Link implements fsutil.LinkFS.
func (d *Disk) Link(from, to string) error {
	return d.entry("link", to, func(dir *node, base string) error {
		n := d.find(from)
		if n == nil {
			return bad("link", from, fs.ErrNotExist)
		}
		if dir.entries[base] != nil {
			return bad("link", to, fs.ErrExist)
		}
		dir.set(base, n)
		return nil
	})
}

// Remove implements fsutil.FS.
func (d *Disk) Remove(name string) error {
	return d.entry("remove", name, func(dir *node, base string) error {
		if dir.entries[base] == nil {
			return bad("remove", name, fs.ErrNotExist)
		}
		dir.set(base, nil)
		return nil
	})
}

// SyncDir implements fsutil.FS.
func (d *Disk) SyncDir(name string) error {
	return d.change("syncdir", name, func() error {
		if n := d.find(name); n != nil {
			clear(n.past)
		}
		return nil
	})
}

type file struct {
	d    *Disk
	n    *node
	name string
}

func (f *file) ReadAt(p []byte, off int64) (int, error) {
	f.d.mu.Lock()
	defer f.d.mu.Unlock()
	if err := f.d.look("read", f.name); err != nil {
		return 0, err
	}
	if off >= int64(len(f.n.data)) {
		return 0, io.EOF
	}
	n := copy(p, f.n.data[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (f *file) WriteAt(p []byte, off int64) (int, error) {
	err := f.d.change("write", f.name, func() error {
		if end := off + int64(len(p)); end > int64(len(f.n.data)) {
			f.n.data = append(slices.Clone(f.n.data), make([]byte, end-int64(len(f.n.data)))...)
		} else {
			f.n.data = slices.Clone(f.n.data)
		}
		copy(f.n.data[off:], p)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (f *file) Truncate(size int64) error {
	return f.d.change("truncate", f.name, func() error {
		f.n.data = slices.Clone(f.n.data[:min(size, int64(len(f.n.data)))])
		return nil
	})
}

func (f *file) Sync() error {
	return f.d.change("sync", f.name, func() error { f.n.synced = f.n.data; return nil })
}

func (f *file) Stat() (fs.FileInfo, error) {
	f.d.mu.Lock()
	defer f.d.mu.Unlock()
	return info{filepath.Base(f.name), &node{dir: f.n.dir, data: f.n.data, made: f.n.made}}, nil
}

func (f *file) Close() error { return nil }

type info struct {
	name string
	n    *node
}

func (i info) Name() string       { return i.name }
func (i info) Size() int64        { return int64(len(i.n.data)) }
func (i info) IsDir() bool        { return i.n.dir }
func (i info) ModTime() time.Time { return i.n.made }
func (i info) Sys() any           { return nil }
func (i info) Mode() fs.FileMode {
	if i.n.dir {
		return fs.ModeDir | 0o700
	}
	return 0o600
}
