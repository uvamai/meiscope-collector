package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/winsec/winsectest"
)

// TestExportedFileIsPrivate: in a directory that gives everybody everything, only the
// system, administrators and the user can open the file. No link is followed, and
// only a fixed drive is accepted.
func TestExportedFileIsPrivate(t *testing.T) {
	p := newTwoPlaces(t)
	key, _ := setUpMode(t, p.dir)
	env, to := p.settings(false, ""), winsectest.Dir(t)
	open, junction := filepath.Join(to, "open"), filepath.Join(to, "junction")
	winsectest.Mkdir(t, open, winsectest.Loose)
	winsectest.Junction(t, junction, open)
	file := filepath.Join(open, "key")
	if _, err := exportTo(t, env, file); err != nil || contentOf(t, file) != key.Text()+"\n" {
		t.Fatal(err)
	}
	rights := winsectest.Rights(t, file)
	if !strings.Contains(rights, "D:P(") || strings.Contains(rights, ";WD)") || strings.Contains(rights, ";ID;") || strings.Count(rights, "(") != strings.Count(rights, "(A;;FA;;;") {
		t.Error(rights)
	}
	if left := contentsOf(t, open); len(left) != 1 {
		t.Errorf("%d files", len(left))
	}
	const place = "the file must be in a folder on a fixed drive of this machine"
	for _, path := range []string{filepath.Join(junction, "new"), `\\localhost\c$\Windows\Temp\new`, filepath.Join(open, "new") + ":stream", filepath.VolumeName(to) + `\new`} {
		if _, err := exportTo(t, env, path); err == nil || !strings.Contains(err.Error(), place) {
			t.Errorf("%s: %v", path, err)
		}
	}
	if _, err := exportTo(t, env, file); err == nil || !strings.Contains(err.Error(), "never overwritten") {
		t.Errorf("a second time: %v", err)
	}
	if left := contentsOf(t, open); len(left) != 1 {
		t.Errorf("%d files afterwards", len(left))
	}
}

// TestPipesOfATerminal: Git Bash and Cygwin show what a program writes to such a pipe.
func TestPipesOfATerminal(t *testing.T) {
	for name, want := range map[string]bool{
		`\msys-dd50a72ab4668b33-pty0-to-master`:   true,
		`\cygwin-e022582115c10879-pty4-to-master`: true,
		`\msys-dd50a72ab4668b33-1234-pipe-0x1`:    false,
		`\my-pty0-to-master`:                      false,
		"":                                        false,
	} {
		if ptyPipe(name) != want {
			t.Errorf("%q: %t", name, !want)
		}
	}
	console, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if err != nil {
		t.Logf("no console here, so that one is not tried: %v", err)
		return
	}
	defer func() { _ = console.Close() }()
	if !onScreen(console) {
		t.Error("the console counts as a pipe")
	}
}
