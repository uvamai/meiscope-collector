package main

import (
	"errors"
	"fmt"
	"strings"
)

// removalSwitches are what the installer puts after the command that deletes.
type removalSwitches struct {
	deleteState bool // DELETESTATE=1 was given to the removal
	rollbackOff bool // DISABLEROLLBACK has a value
}

// parseRemoval reads the switches. The command deletes, so anything that it does not
// know stops it. Nothing comes from the environment: only the installer decides.
func parseRemoval(args []string) (removalSwitches, error) {
	var s removalSwitches
	for _, a := range args {
		name, value, ok := strings.Cut(a, "=")
		switch {
		case ok && name == "DELETESTATE" && (value == "" || value == "1"):
			s.deleteState = value == "1"
		case ok && name == "DISABLEROLLBACK":
			s.rollbackOff = value != ""
		default:
			return removalSwitches{}, fmt.Errorf("unexpected argument %q", a)
		}
	}
	return s, nil
}

// removeStateDecide returns why the remove-state command must stop before it
// deletes anything: the service is still there, or the state would be deleted
// while Windows rollback is switched off. nil means go on. serviceGone returns nil
// when the service is gone, or why it is not.
func removeStateDecide(serviceGone func() error, s removalSwitches) error {
	if err := serviceGone(); err != nil {
		return err
	}
	if s.deleteState && s.rollbackOff {
		return errors.New("the state stays: Windows rollback is switched off, so a removal that deletes the state cannot be undone")
	}
	return nil
}
