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

	if err := removeStateDecide(there, false, false); err == nil {
		t.Fatal("it went on although the service is still there")
	}
	if err := removeStateDecide(gone, false, false); err != nil {
		t.Fatalf("it stopped although the service is gone: %v", err)
	}
}

// TestRemoveStateDecideStopsWithoutRollback: the state is deleted only when
// Windows rollback is switched on.
func TestRemoveStateDecideStopsWithoutRollback(t *testing.T) {
	gone := func() error { return nil }

	if err := removeStateDecide(gone, true, true); err == nil {
		t.Fatal("it deleted the state although rollback is switched off")
	}
	if err := removeStateDecide(gone, true, false); err != nil {
		t.Fatalf("it stopped although rollback is on: %v", err)
	}
	if err := removeStateDecide(gone, false, true); err != nil {
		t.Fatalf("it stopped without the state being deleted: %v", err)
	}
}
