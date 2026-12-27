package main

import "syscall"

const (
	prGetDumpable = 3 // PR_GET_DUMPABLE
	prSetDumpable = 4 // PR_SET_DUMPABLE
)

// noMemoryImage tells the kernel that this process is not to be written to a
// file when it crashes: its memory holds the private key and credentials. A
// limit of the size alone does not do that, the kernel ignores it for an image
// that it hands to a program. A user who is not root can then not read the
// memory of the process either.
func noMemoryImage() error {
	if _, _, errno := syscall.Syscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); errno != 0 {
		return errno
	}
	return nil
}
