//go:build windows

package fsutil

import (
	"errors"
	"syscall"
	"unsafe"
)

var (
	kernel32               = syscall.NewLazyDLL("kernel32.dll")
	procGetDiskFreeSpaceEx = kernel32.NewProc("GetDiskFreeSpaceExW")
)

// freeSpace returns the free and total bytes of the file system that holds
// dir, as an unprivileged user sees them (GetDiskFreeSpaceExW).
func freeSpace(dir string) (free, total uint64, ok bool) {
	p, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return 0, 0, false
	}
	var freeToCaller, totalBytes, totalFree uint64
	r1, _, _ := procGetDiskFreeSpaceEx.Call(
		uintptr(unsafe.Pointer(p)),             //nolint:gosec // the call needs addresses
		uintptr(unsafe.Pointer(&freeToCaller)), //nolint:gosec // the call needs addresses
		uintptr(unsafe.Pointer(&totalBytes)),   //nolint:gosec // the call needs addresses
		uintptr(unsafe.Pointer(&totalFree)),    //nolint:gosec // the call needs addresses
	)
	if r1 == 0 {
		return 0, 0, false
	}
	return freeToCaller, totalBytes, true
}

func isDiskFull(err error) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	// ERROR_HANDLE_DISK_FULL and ERROR_DISK_FULL.
	return errno == 39 || errno == 112
}
