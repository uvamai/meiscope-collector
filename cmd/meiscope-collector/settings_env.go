//go:build !msi || !windows

package main

import "io"

// installed: see settings_msi_windows.go.
const installed = false

// serviceUsage and serviceCmd: see service_msi_windows.go.
const serviceUsage = ""

func serviceCmd([]string, io.Writer, io.Writer, func(string) string) int { return 2 }

// packaged is how this program calls its package at the core. Only the build for
// the installer is an msi: another one has not its protections.
func packaged(flag string) string {
	if flag == "msi" {
		return ""
	}
	return flag
}

// settingsFrom: the settings are in the environment of the process. A test
// replaces it.
var settingsFrom = func(process func(string) string) (getenv func(string) string, warnings []string, err error) {
	return process, nil, nil
}
