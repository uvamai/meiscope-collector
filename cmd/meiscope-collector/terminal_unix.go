//go:build linux || darwin

package main

import (
	"errors"
	"os"
	"os/signal"
	"syscall"
	"time"
	"unsafe"
)

// hideInput switches off the display of what is typed when f is a terminal
// and returns the function that switches it back on and drops the input nobody
// has read: the next program at the terminal, usually the shell, would show it
// and might run it. It returns nil when f is not a terminal; if it is one, first
// is called before anything is changed.
func hideInput(f *os.File, first func()) (restore func(), err error) {
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	old, err := termios(f)
	if err != nil && noTerminal(st, err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	hidden := *old
	hidden.Lflag &^= syscall.ECHO
	hidden.Lflag |= syscall.ICANON | syscall.ISIG
	first()
	if err := setTermios(f, &hidden); err != nil {
		return nil, err
	}
	return func() { _ = ioctl(f, ioctlSetTermiosFlush, old) }, nil
}

// noTerminal reports whether f with the description st is none, after termios(f)
// gave err: a pipe, a file, /dev/null.
func noTerminal(st os.FileInfo, err error) bool {
	return st.Mode()&os.ModeCharDevice == 0 || errors.Is(err, syscall.ENOTTY) || errors.Is(err, syscall.ENODEV)
}

// onScreen reports whether what is written to f can be seen: f is a terminal, or
// nobody can tell.
func onScreen(f *os.File) bool {
	st, err := f.Stat()
	if err != nil {
		return true
	}
	_, err = termios(f)
	return err == nil || !noTerminal(st, err)
}

// stopSignal is sent by Ctrl-Z.
const stopSignal = syscall.SIGTSTP

// suspend stops the process and returns when it goes on. Go does not give
// stopSignal its default action back once it was caught, so this uses another
// signal that stops a process. Like Ctrl-Z it does nothing where no shell
// could let the process go on, for example for the first process of a
// container: then suspend returns after a moment.
func suspend() {
	goOn := make(chan os.Signal, 1)
	signal.Notify(goOn, syscall.SIGCONT)
	defer signal.Stop(goOn)
	_ = syscall.Kill(os.Getpid(), syscall.SIGTTOU)
	select {
	case <-goOn:
	case <-time.After(time.Second):
	}
}

func termios(f *os.File) (*syscall.Termios, error) {
	var t syscall.Termios
	return &t, ioctl(f, ioctlGetTermios, &t)
}

func setTermios(f *os.File, t *syscall.Termios) error { return ioctl(f, ioctlSetTermios, t) }

func ioctl(f *os.File, req uintptr, t *syscall.Termios) error {
	c, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var errno syscall.Errno
	if err := c.Control(func(fd uintptr) {
		_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, fd, req, uintptr(unsafe.Pointer(t))) //nolint:gosec // the terminal settings call takes the address of a termios
	}); err != nil {
		return err
	}
	if errno != 0 {
		return errno
	}
	return nil
}
