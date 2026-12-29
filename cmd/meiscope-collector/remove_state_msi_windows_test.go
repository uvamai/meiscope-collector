//go:build msi

package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/settings"
	"github.com/uvamai/meiscope-collector/internal/winsec"
	"github.com/uvamai/meiscope-collector/internal/winsec/winsectest"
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

// TestRemoveStateDeletesTheState is the real deletion: with DELETESTATE=1 the
// state, logs, settings and the data folder itself are gone.
func TestRemoveStateDeletesTheState(t *testing.T) {
	outer := installDir()
	if _, err := os.Lstat(outer); err == nil {
		t.Fatalf("%s is there: this test needs a machine without a collector", outer)
	}
	if err := serviceGone(); err != nil {
		t.Fatalf("a service is there: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(outer) })

	makeDataFolder(t)
	getenv := func(name string) string {
		if name == "DELETESTATE" {
			return "1"
		}
		return ""
	}
	var stderr strings.Builder
	if err := removeStateCmd(io.Discard, &stderr, getenv, nil); err != nil {
		t.Fatalf("remove-state: %v (%s)", err, stderr.String())
	}
	if _, err := os.Lstat(outer); !os.IsNotExist(err) {
		t.Errorf("the data folder is still there: %v", err)
	}
}

// TestRemoveStateKeepsTheStateWithoutDeleteState: without DELETESTATE=1 the
// state stays, and the logs, settings and the data folder still go.
func TestRemoveStateKeepsTheStateWithoutDeleteState(t *testing.T) {
	outer := installDir()
	if _, err := os.Lstat(outer); err == nil {
		t.Fatalf("%s is there: this test needs a machine without a collector", outer)
	}
	if err := serviceGone(); err != nil {
		t.Fatalf("a service is there: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(outer) })

	makeDataFolder(t)
	getenv := func(string) string { return "" }
	var stderr strings.Builder
	if err := removeStateCmd(io.Discard, &stderr, getenv, nil); err != nil {
		t.Fatalf("remove-state: %v (%s)", err, stderr.String())
	}
	state := identity.DefaultDir()
	if _, err := os.Lstat(state); err != nil {
		t.Errorf("the state was removed without DELETESTATE=1: %v", err)
	}
	if _, err := os.Lstat(outer); !os.IsNotExist(err) {
		t.Errorf("the data folder is still there: %v", err)
	}
}

// TestRemoveStateStopsForTheService: while the service is still there the
// command deletes nothing.
func TestRemoveStateStopsForTheService(t *testing.T) {
	i := install(t)
	i.prepare()
	getenv := func(name string) string {
		if name == "DELETESTATE" {
			return "1"
		}
		return ""
	}
	var stderr strings.Builder
	if err := removeStateCmd(io.Discard, &stderr, getenv, nil); err == nil || !strings.Contains(err.Error(), "still there") {
		t.Fatalf("remove-state: %v", err)
	}
	if _, err := os.Lstat(installDir()); err != nil {
		t.Errorf("the data folder was touched while the service was there: %v", err)
	}
}
