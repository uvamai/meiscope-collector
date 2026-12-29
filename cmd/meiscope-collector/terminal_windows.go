package main

import (
	"os"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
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

// onScreen reports whether what is written to f can be seen: f is a console, the
// pipe behind which Git Bash and Cygwin have their terminal, or nobody can tell.
func onScreen(f *os.File) bool {
	h := windows.Handle(f.Fd())
	switch kind, err := windows.GetFileType(h); {
	case err != nil:
		return true
	case kind == windows.FILE_TYPE_CHAR:
		var mode uint32
		return windows.GetConsoleMode(h, &mode) == nil
	case kind != windows.FILE_TYPE_PIPE:
		return false
	}
	var info struct { // FILE_NAME_INFO
		size uint32
		name [windows.MAX_PATH]uint16
	}
	if err := windows.GetFileInformationByHandleEx(h, windows.FileNameInfo, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil { //nolint:gosec // the call needs the address
		return false // a pipe without a name, or a socket
	}
	return ptyPipe(windows.UTF16ToString(info.name[:]))
}

// ptyPipe knows the names that Git Bash (MSYS2) and Cygwin give the pipes of a
// terminal, such as \msys-dd50a72ab4668b33-pty0-to-master.
func ptyPipe(name string) bool {
	return (strings.HasPrefix(name, `\msys-`) || strings.HasPrefix(name, `\cygwin-`)) && strings.Contains(name, "-pty")
}
