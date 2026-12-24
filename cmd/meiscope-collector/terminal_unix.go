//go:build linux || darwin

package main

import (
	"errors"
	"os"
	"syscall"
	"unsafe"
)

// hideInput switches off the display of what is typed when f is a terminal
// and returns the function that switches it back on. It returns nil when f is
// not a terminal.
func hideInput(f *os.File) (restore func(), err error) {
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	old, err := termios(f)
	if err != nil && (st.Mode()&os.ModeCharDevice == 0 || errors.Is(err, syscall.ENOTTY) || errors.Is(err, syscall.ENODEV)) {
		return nil, nil // a pipe, a file, /dev/null
	}
	if err != nil {
		return nil, err
	}
	hidden := *old
	hidden.Lflag &^= syscall.ECHO
	hidden.Lflag |= syscall.ICANON | syscall.ISIG
	if err := setTermios(f, &hidden); err != nil {
		return nil, err
	}
	return func() { _ = setTermios(f, old) }, nil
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
