//go:build !linux && !darwin && !windows

package main

import (
	"errors"
	"os"
	"syscall"
)

// stopSignal is never sent: no terminal is supported.
const stopSignal = syscall.Signal(0)

func suspend() {}

// hideInput cannot hide what is typed on this system, so it refuses every
// character device but accepts pipes and files.
func hideInput(f *os.File, _ func()) (restore func(), err error) {
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Mode()&os.ModeCharDevice != 0 {
		return nil, errors.New("this system is not supported")
	}
	return nil, nil
}

// onScreen reports whether what is written to f can be seen, or nobody can tell.
func onScreen(f *os.File) bool {
	st, err := f.Stat()
	return err != nil || st.Mode()&os.ModeCharDevice != 0
}
