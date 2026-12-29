package main

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/winsec"
)

const (
	notAdmins  = "the set-up that was there was not made by an administrator; it was "
	changeable = "others than administrators could change the set-up that was there; it was "
	notChecked = "nobody could check who made the set-up that was there; it was "
)

// "vault use" and "vault off" say in one line when the setup that they replace or
// remove was not an administrator's.
func TestWhoMadeTheOldVaultSetup(t *testing.T) {
	old := whoMade
	t.Cleanup(func() { whoMade = old })
	for name, c := range map[string]struct {
		maker winsec.Maker
		err   error
		line  string
	}{
		"nobody, there is none": {winsec.NoFile, nil, ""},
		"an administrator":      {winsec.Administrator, nil, ""},
		"somebody else":         {winsec.SomebodyElse, nil, notAdmins},
		"changeable":            {winsec.Changeable, nil, changeable},
		"not known":             {winsec.NoFile, errors.New("synthetic"), notChecked},
	} {
		h := newVaultHost(t, fullVault)
		whoMade = func(*statedir.Dir, string) (winsec.Maker, error) { return c.maker, c.err }
		for what, out := range map[string]string{
			"replaced": h.ok("vault", "use", h.setup, "--remove-file-values"),
			"removed":  h.ok("vault", "off", "--yes"),
		} {
			if c.line == "" && strings.Contains(out, "that was there") || c.line != "" && strings.Count(out, c.line+what+"\n") != 1 {
				t.Errorf("%s, %s: %s", name, what, out)
			}
		}
	}
}

// Nothing is said of a change that did not happen, and nobody looks after it.
func TestWhoMadeTheOldVaultSetupOnlyAfterTheChange(t *testing.T) {
	old := whoMade
	t.Cleanup(func() { whoMade = old })
	whoMade = func(*statedir.Dir, string) (winsec.Maker, error) { return winsec.SomebodyElse, nil }
	h := newVaultHost(t, fullVault)
	h.ok("vault", "use", h.setup, "--remove-file-values")
	if out, err := h.run("vault", "off"); err == nil || strings.Contains(out, "that was there") {
		t.Errorf("off without --yes: %v, %s", err, out)
	}
	// A directory in its place can be neither replaced nor removed.
	if err := errors.Join(os.Remove(h.installed), os.Mkdir(h.installed, 0o700), os.WriteFile(h.installed+"/x", nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"vault", "use", h.setup}, {"vault", "off", "--yes"}} {
		if out, err := h.run(args...); err == nil || strings.Contains(out, "that was there") {
			t.Errorf("%v: %v, %s", args, err, out)
		}
	}
	whoMade = old
	if out := newVaultHost(t, fullVault).ok("vault", "use", h.setup, "--remove-file-values"); strings.Contains(out, "that was there") {
		t.Errorf("a new setup: %s", out)
	}
}
