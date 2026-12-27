package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
)

// TestNoMemoryImage: every command switches the image off before it does
// anything else. The files of the process in /proc then belong to root; setting
// up a state directory that is open to others does not need them.
func TestNoMemoryImage(t *testing.T) {
	dumpable := func() uintptr {
		r, _, errno := syscall.Syscall(syscall.SYS_PRCTL, prGetDumpable, 0, 0)
		if errno != 0 {
			t.Fatal(errno)
		}
		return r
	}
	for _, args := range [][]string{{"version"}, {}, {"unknown"}} {
		if _, _, errno := syscall.Syscall(syscall.SYS_PRCTL, prSetDumpable, 1, 0); errno != 0 {
			t.Fatal(errno)
		}
		run(context.Background(), args, io.Discard, io.Discard, envOf(nil))
		if dumpable() != 0 {
			t.Errorf("%q: a crash would write the memory to a file", args)
		}
	}

	core, tmp := enroltest.NewCore(t), t.TempDir()
	state := filepath.Join(tmp, "state")
	if err := os.Mkdir(state, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, errOut, err := runEnrol(t, enrolEnv(core, tmp), "", "--token", "mse1_memory"); err != nil {
		t.Fatalf("%v (%s)", err, errOut)
	}
	if st, err := os.Stat(state); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("the state directory: %v, %v", st.Mode(), err)
	}
	if dumpable() != 0 {
		t.Error("switched on again")
	}
}
