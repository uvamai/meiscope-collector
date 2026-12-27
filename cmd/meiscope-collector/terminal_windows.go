package main

import (
	"os"
	"syscall"
)

var (
	kernel32                = syscall.NewLazyDLL("kernel32.dll")
	setConsoleMode          = kernel32.NewProc("SetConsoleMode")
	flushConsoleInputBuffer = kernel32.NewProc("FlushConsoleInputBuffer")
)

// stopSignal is never sent: a console has no Ctrl-Z that stops a program.
const stopSignal = syscall.Signal(0)

func suspend() {}

// hideInput switches off the display of what is typed when f is a console
// and returns the function that switches it back on and drops the input nobody
// has read, which the shell would get otherwise. It returns nil when f is not a
// console; if it is one, first is called before anything is changed.
func hideInput(f *os.File, first func()) (restore func(), err error) {
	const echoInput, lineInput, processedInput = 0x4, 0x2, 0x1
	h := syscall.Handle(f.Fd())
	var old uint32
	if err := syscall.GetConsoleMode(h, &old); err != nil {
		return nil, nil //nolint:nilerr // not a console: a pipe or a file
	}
	set := func(mode uint32) error {
		if ok, _, err := setConsoleMode.Call(uintptr(h), uintptr(mode)); ok == 0 {
			return err
		}
		return nil
	}
	first()
	if err := set(old&^echoInput | lineInput | processedInput); err != nil {
		return nil, err
	}
	return func() {
		_, _, _ = flushConsoleInputBuffer.Call(uintptr(h))
		_ = set(old)
	}, nil
}
