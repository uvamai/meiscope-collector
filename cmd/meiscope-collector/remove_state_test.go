package main

import (
	"errors"
	"testing"
)

// TestRemoveStateDecideStopsForTheService: while the service is still there the
// command stops and deletes nothing.
func TestRemoveStateDecideStopsForTheService(t *testing.T) {
	gone := func() error { return nil }
	there := func() error { return errors.New("the service is still there") }

	if err := removeStateDecide(there, removalSwitches{}); err == nil {
		t.Fatal("it went on although the service is still there")
	}
	if err := removeStateDecide(gone, removalSwitches{}); err != nil {
		t.Fatalf("it stopped although the service is gone: %v", err)
	}
}

// TestRemoveStateDecideStopsWithoutRollback: the state is deleted only when
// Windows rollback is switched on.
func TestRemoveStateDecideStopsWithoutRollback(t *testing.T) {
	gone := func() error { return nil }

	if err := removeStateDecide(gone, removalSwitches{deleteState: true, rollbackOff: true}); err == nil {
		t.Fatal("it deleted the state although rollback is switched off")
	}
	if err := removeStateDecide(gone, removalSwitches{deleteState: true}); err != nil {
		t.Fatalf("it stopped although rollback is on: %v", err)
	}
	if err := removeStateDecide(gone, removalSwitches{rollbackOff: true}); err != nil {
		t.Fatalf("it stopped without the state being deleted: %v", err)
	}
}

// TestParseRemoval: only what the installer gives is accepted, so a wrong word or a
// call for help never deletes.
func TestParseRemoval(t *testing.T) {
	for _, c := range []struct {
		args []string
		want removalSwitches
	}{
		{nil, removalSwitches{}},
		{[]string{"DELETESTATE=", "DISABLEROLLBACK="}, removalSwitches{}},
		{[]string{"DELETESTATE=1", "DISABLEROLLBACK="}, removalSwitches{deleteState: true}},
		{[]string{"DELETESTATE=1", "DISABLEROLLBACK=1"}, removalSwitches{deleteState: true, rollbackOff: true}},
		{[]string{"DISABLEROLLBACK=yes"}, removalSwitches{rollbackOff: true}},
	} {
		if got, err := parseRemoval(c.args); err != nil || got != c.want {
			t.Errorf("%q: %+v, %v, want %+v", c.args, got, err, c.want)
		}
	}
	for _, args := range [][]string{{"--help"}, {"-h"}, {"DELETESTATE"}, {"DELETESTATE=0"}, {"DELETESTATE=1", "more"}, {"deletestate=1"}, {"DELETESTATE=1 "}} {
		if got, err := parseRemoval(args); err == nil || got != (removalSwitches{}) {
			t.Errorf("%q was accepted: %+v", args, got)
		}
	}
}
