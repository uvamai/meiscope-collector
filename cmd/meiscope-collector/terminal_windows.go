package main

import (
	"os"
	"syscall"
)

var setConsoleMode = syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")

// hideInput switches off the display of what is typed when f is a console
// and returns the function that switches it back on. It returns nil when f is
// not a console.
func hideInput(f *os.File) (restore func(), err error) {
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
	if err := set(old&^echoInput | lineInput | processedInput); err != nil {
		return nil, err
	}
	return func() { _ = set(old) }, nil
}
