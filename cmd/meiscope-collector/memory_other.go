//go:build !linux

package main

// noMemoryImage does nothing: only Linux has this switch.
func noMemoryImage() error { return nil }
