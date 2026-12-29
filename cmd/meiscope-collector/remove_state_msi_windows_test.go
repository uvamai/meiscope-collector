//go:build msi

package main

import (
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/settings"
	"github.com/uvamai/meiscope-collector/internal/winsec"
	"github.com/uvamai/meiscope-collector/internal/winsec/winsectest"
	"github.com/uvamai/meiscope-collector/internal/winservice"
)

// makeDataFolder makes the data folder of the installed collector, with its
// state, logs and settings, as service prepare does. The service must be gone.
func makeDataFolder(t *testing.T) {
	t.Helper()
	outer := installDir()
	state, logs := identity.DefaultDir(), filepath.Join(outer, logDir)
	must(t, winsec.MakeDir(outer, winsec.ServiceReads))
	must(t, winsec.MakeDir(state, winsec.ServiceWrites))
	must(t, winsec.MakeDir(logs, winsec.ServiceWrites))
	winsectest.File(t, filepath.Join(outer, settings.File), winsectest.Admin, "MEISCOPE_CORE_URL=https://core.example\n")
	winsectest.File(t, filepath.Join(logs, logFile), winsectest.Admin, "")
	winsectest.File(t, filepath.Join(state, "identity.json"), winsectest.Admin, "")
}

// events collects what would go to the event log.
type events struct{ got []winservice.Event }

func (e *events) reporter() *winservice.Reporter {
	return winservice.NewReporter(clock.System{}, func(one winservice.Event) error { e.got = append(e.got, one); return nil })
}

// emptyMachine makes sure that there is no collector, and removes what the test makes.
func emptyMachine(t *testing.T) (outer string) {
	t.Helper()
	outer = installDir()
	if _, err := os.Lstat(outer); err == nil {
		t.Fatalf("%s is there: this test needs a machine without a collector", outer)
	}
	if err := serviceGone(); err != nil {
		t.Fatalf("a service is there: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(outer) })
	return outer
}

// TestRemoveStateDeletesTheState is the real deletion: with DELETESTATE=1 the
// state, logs, settings and the data folder itself are gone, and it says so.
func TestRemoveStateDeletesTheState(t *testing.T) {
	outer := emptyMachine(t)
	makeDataFolder(t)
	var out strings.Builder
	var e events
	if err := removeStateCmd(&out, e.reporter(), removalSwitches{deleteState: true}); err != nil {
		t.Fatalf("remove-state: %v", err)
	}
	if _, err := os.Lstat(outer); !os.IsNotExist(err) {
		t.Errorf("the data folder is still there: %v", err)
	}
	if !slices.Equal(e.got, []winservice.Event{winservice.StateDeleted}) || !strings.Contains(out.String(), "were deleted") {
		t.Errorf("events %v, output %q", e.got, out.String())
	}

	// With nothing there, nothing is said to be deleted.
	out.Reset()
	if err := removeStateCmd(&out, e.reporter(), removalSwitches{deleteState: true}); err != nil || len(e.got) != 1 || strings.Contains(out.String(), "deleted.") {
		t.Errorf("the second time: %v, events %v, output %q", err, e.got, out.String())
	}
}

// TestRemoveStateNamesWhatStays: when a file cannot be deleted, nobody says that the
// state was deleted, and the file is named where somebody can read it.
func TestRemoveStateNamesWhatStays(t *testing.T) {
	emptyMachine(t)
	makeDataFolder(t)
	held := filepath.Join(identity.DefaultDir(), "identity.json")
	release, err := winsectest.Hold(held, windows.FILE_SHARE_READ)
	must(t, err)
	defer release()
	var out strings.Builder
	var e events
	err = removeStateCmd(&out, e.reporter(), removalSwitches{deleteState: true})
	if err == nil || !strings.Contains(err.Error(), held) || out.Len() > 0 {
		t.Errorf("remove-state: %v, output %q", err, out.String())
	}
	if len(e.got) != 1 || e.got[0].ID != winservice.StateNotDeleted.ID || !strings.Contains(e.got[0].Text, held) {
		t.Errorf("events %v", e.got)
	}
}

// TestRemoveStateKeepsTheStateWithoutDeleteState: without DELETESTATE=1 the state,
// the logs and the settings stay, also when somebody asks for help or mistypes.
func TestRemoveStateKeepsTheStateWithoutDeleteState(t *testing.T) {
	emptyMachine(t)
	makeDataFolder(t)
	for _, c := range []struct {
		args []string
		code int
		say  string
	}{
		{nil, 0, "stay in"},
		{[]string{"DELETESTATE=", "DISABLEROLLBACK="}, 0, "stay in"},
		{[]string{"--help"}, 2, "Usage:"},
		{[]string{"DELETESTATE=1", "--help"}, 2, "Usage:"},
		{[]string{"DELETESTATE=1", "OTHER=1"}, 2, "Usage:"},
		{[]string{"DELETESTATE=1", "DISABLEROLLBACK=1"}, 1, "rollback is switched off"},
	} {
		var out, errb strings.Builder
		noEnvironment := func(string) string { return "" }
		t.Setenv("DELETESTATE", "1") // only the installer decides
		if code := serviceCmd(append([]string{"remove-state"}, c.args...), &out, &errb, noEnvironment); code != c.code || !strings.Contains(out.String()+errb.String(), c.say) {
			t.Errorf("%q: code %d, %q %q", c.args, code, out.String(), errb.String())
		}
		for _, path := range []string{filepath.Join(identity.DefaultDir(), "identity.json"), filepath.Join(installDir(), logDir, logFile), filepath.Join(installDir(), settings.File)} {
			if _, err := os.Lstat(path); err != nil {
				t.Fatalf("%q: %v", c.args, err)
			}
		}
	}
}

// TestRemoveStateStopsForTheService: while the service is still there the command
// deletes nothing. One that Windows has marked for deletion, and that only a program
// with an open window keeps in the list, is no such service.
func TestRemoveStateStopsForTheService(t *testing.T) {
	i := install(t)
	i.prepare()
	var e events
	if err := removeStateCmd(io.Discard, e.reporter(), removalSwitches{deleteState: true}); err == nil || !strings.Contains(err.Error(), "still there") {
		t.Fatalf("remove-state: %v", err)
	}
	if _, err := os.Lstat(identity.DefaultDir()); err != nil {
		t.Errorf("the state was touched while the service was there: %v", err)
	}
	if len(e.got) != 1 || e.got[0].ID != winservice.StateNotDeleted.ID {
		t.Errorf("events %v", e.got)
	}

	must(t, i.Delete()) // i is still open
	if err := removeStateCmd(io.Discard, e.reporter(), removalSwitches{deleteState: true}); err != nil {
		t.Errorf("the service is marked for deletion: %v", err)
	}
	if _, err := os.Lstat(i.outer); !os.IsNotExist(err) {
		t.Errorf("the data folder is still there: %v", err)
	}
	i.deleted = true
}

// TestServiceCommandsNeedTheirExactWords: help or a wrong word runs nothing.
func TestServiceCommandsNeedTheirExactWords(t *testing.T) {
	outer := emptyMachine(t)
	for _, args := range [][]string{{}, {"--help"}, {"prepare", "--help"}, {"prepare", "other"}, {"start", "now"}, {"check", "it"}, {"stop", "-h"}, {"run", "x"}, {"remove"}} {
		var out, errb strings.Builder
		if code := serviceCmd(args, &out, &errb, os.Getenv); code != 2 || !strings.Contains(errb.String(), "Usage:") {
			t.Errorf("%q: code %d, %q", args, code, errb.String())
		}
	}
	if _, err := os.Lstat(outer); !os.IsNotExist(err) {
		t.Errorf("a folder was made: %v", err)
	}
}
