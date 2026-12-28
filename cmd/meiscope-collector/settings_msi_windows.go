//go:build msi

package main

import (
	"os"
	"path/filepath"

	"github.com/uvamai/meiscope-collector/internal/egress"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/settings"
)

// installed says that this is the program that the installer for Windows puts
// into its fixed folders. Only this build tag makes it one.
const installed = true

// packaged is how this program calls its package at the core.
func packaged(string) string { return "msi" }

// settingsFrom reads the settings from the file. warnings are about settings of
// the process, which somebody may believe to be used.
var settingsFrom = func(func(string) string) (getenv func(string) string, warnings []string, err error) {
	egress.IgnoreEnvironment()
	getenv, err = settings.Load(filepath.Dir(identity.DefaultDir()))
	return getenv, settings.NotUsed(os.Environ()), err
}
