package main

import "syscall"

const (
	ioctlGetTermios = syscall.TIOCGETA
	ioctlSetTermios = syscall.TIOCSETA
	// ioctlSetTermiosFlush also drops the input nobody has read.
	ioctlSetTermiosFlush = syscall.TIOCSETAF
)
