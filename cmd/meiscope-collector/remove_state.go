package main

import "errors"

// removeStateDecide returns why the remove-state command must stop before it
// deletes anything: the service is still there, or the state would be deleted
// while Windows rollback is switched off. nil means go on. serviceExists
// returns nil when the service is gone, or why it is not.
func removeStateDecide(serviceExists func() error, deleteState, rollbackOff bool) error {
	if err := serviceExists(); err != nil {
		return err
	}
	if deleteState && rollbackOff {
		return errors.New("the state stays: Windows rollback is switched off, so a removal that deletes the state cannot be undone")
	}
	return nil
}
