package winsec

import (
	"errors"
	"os"
	"testing"
)

// TestADirectoryOfTheUser is accepted, but not by the program that the MSI
// installs, which is built with the tag msi.
func TestADirectoryOfTheUser(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	check(t, err)
	defer func() { _ = root.Close() }()
	p, err := In(root)
	if !OwnDirectories {
		if !errors.Is(err, ErrRefused) {
			t.Errorf("installed: %v", err)
		}
		return
	}
	check(t, err)
	f, err := p.Create("a", false)
	check(t, err)
	check(t, errors.Join(p.Check(f, true), f.Close()))
	file(t, root.Name()+`\b`, loose)
	g, err := root.Open("b")
	check(t, err)
	refused(t, "open to everybody", p.Check(g, false), everyoneSID)
	check(t, g.Close())
}
