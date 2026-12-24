package main

import "syscall"

const (
	ioctlGetTermios = syscall.TCGETS
	ioctlSetTermios = syscall.TCSETS
	// ioctlSetTermiosFlush (TCSETSF) also drops the input nobody has read.
	ioctlSetTermiosFlush = syscall.TCSETS + 2
)
