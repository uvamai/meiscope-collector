package winsec

import (
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"testing"
)

// fakeNode is an entry of an in-memory tree.
type fakeNode struct {
	kind     EntryKind
	children map[string]*fakeNode // a directory's entries
	undel    bool                 // Remove refuses it
}

// fakeRemover is a Remover over fakeNode trees. removed records, in order, the
// path of every entry that was removed.
type fakeRemover struct {
	dir     *fakeNode
	path    string
	removed *[]string
}

func (f fakeRemover) Entries() ([]string, error) {
	var names []string
	for n := range f.dir.children {
		names = append(names, n)
	}
	sort.Strings(names)
	return names, nil
}

func (f fakeRemover) Open(name string) (EntryKind, Remover, error) {
	n, ok := f.dir.children[name]
	if !ok {
		return 0, nil, fmt.Errorf("%s/%s: %w", f.path, name, fs.ErrNotExist)
	}
	if n.kind == EntryDir {
		return EntryDir, fakeRemover{dir: n, path: f.path + "/" + name, removed: f.removed}, nil
	}
	return n.kind, nil, nil
}

func (f fakeRemover) Remove(name string) error {
	n, ok := f.dir.children[name]
	if !ok {
		return fmt.Errorf("%s/%s: not there", f.path, name)
	}
	if n.undel {
		return fmt.Errorf("%s/%s: cannot be deleted", f.path, name)
	}
	delete(f.dir.children, name)
	*f.removed = append(*f.removed, f.path+"/"+name)
	return nil
}

func (f fakeRemover) Close() error { return nil }

// TestRemoveTreeRemovesALinkNotItsTarget: a link is removed as a link and the
// removal never enters it, so what it points to is not touched.
func TestRemoveTreeRemovesALinkNotItsTarget(t *testing.T) {
	dir := &fakeNode{kind: EntryDir, children: map[string]*fakeNode{
		"link":  {kind: EntryLink},
		"plain": {kind: EntryFile},
	}}
	var removed []string
	rm := fakeRemover{dir: dir, path: "/data", removed: &removed}
	var reported []string
	RemoveTree(rm, "link", func(err error) { reported = append(reported, err.Error()) })

	if len(reported) != 0 {
		t.Fatalf("reported %v", reported)
	}
	if len(removed) != 1 || removed[0] != "/data/link" {
		t.Errorf("removed %v", removed)
	}
	if _, ok := dir.children["link"]; ok {
		t.Error("the link is still there")
	}
	if _, ok := dir.children["plain"]; !ok {
		t.Error("a file beside the link was removed")
	}
}

// TestRemoveTreeReportsWhatItCannotDeleteAndGoesOn: an entry that cannot be
// removed is named, and the rest of the directory is still removed.
func TestRemoveTreeReportsWhatItCannotDeleteAndGoesOn(t *testing.T) {
	dir := &fakeNode{kind: EntryDir, children: map[string]*fakeNode{
		"held":  {kind: EntryFile, undel: true},
		"plain": {kind: EntryFile},
		"sub": {kind: EntryDir, children: map[string]*fakeNode{
			"inner": {kind: EntryFile},
		}},
	}}
	var removed []string
	rm := fakeRemover{dir: dir, path: "/data", removed: &removed}
	var reported []string
	RemoveTree(rm, "held", func(err error) { reported = append(reported, err.Error()) })
	RemoveTree(rm, "plain", func(err error) { reported = append(reported, err.Error()) })
	RemoveTree(rm, "sub", func(err error) { reported = append(reported, err.Error()) })

	if len(reported) != 1 || !strings.Contains(reported[0], "held") || !strings.Contains(reported[0], "cannot be deleted") {
		t.Fatalf("reported %v", reported)
	}
	want := []string{"/data/plain", "/data/sub/inner", "/data/sub"}
	if len(removed) != len(want) {
		t.Fatalf("removed %v, want %v", removed, want)
	}
	for i := range want {
		if removed[i] != want[i] {
			t.Errorf("removed %v, want %v", removed, want)
		}
	}
	if _, ok := dir.children["held"]; !ok {
		t.Error("the held file was removed")
	}
}

// TestRemoveTreeEmptiesADirectoryThroughItsOwnHandle: a whole directory is
// removed, links included, and nothing outside it is touched.
func TestRemoveTreeEmptiesADirectoryThroughItsOwnHandle(t *testing.T) {
	dir := &fakeNode{kind: EntryDir, children: map[string]*fakeNode{
		"sub": {kind: EntryDir, children: map[string]*fakeNode{
			"link":  {kind: EntryLink},
			"plain": {kind: EntryFile},
			"deep": {kind: EntryDir, children: map[string]*fakeNode{
				"leaf": {kind: EntryFile},
			}},
		}},
		"kept": {kind: EntryFile},
	}}
	var removed []string
	rm := fakeRemover{dir: dir, path: "/data", removed: &removed}
	var reported []string
	RemoveTree(rm, "sub", func(err error) { reported = append(reported, err.Error()) })

	if len(reported) != 0 {
		t.Fatalf("reported %v", reported)
	}
	if _, ok := dir.children["sub"]; ok {
		t.Error("the directory is still there")
	}
	if _, ok := dir.children["kept"]; !ok {
		t.Error("an entry beside the directory was removed")
	}
}

// TestRemoveTreeAcceptsWhatIsNotThere: a name that is not there needs no removal.
func TestRemoveTreeAcceptsWhatIsNotThere(t *testing.T) {
	var removed []string
	rm := fakeRemover{dir: &fakeNode{kind: EntryDir}, path: "/data", removed: &removed}
	RemoveTree(rm, "none", func(err error) { t.Errorf("reported %v", err) })
	if len(removed) > 0 {
		t.Errorf("removed %v", removed)
	}
}
