//go:build !msi

package winsec

// OwnDirectories is true in a program that the MSI does not install, as in
// development: it may also work in a directory of the user who runs it.
const OwnDirectories = true
