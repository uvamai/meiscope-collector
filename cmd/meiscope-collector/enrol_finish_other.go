//go:build !msi || !windows

package main

import (
	"context"
	"io"

	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/platform"
)

// enrolFinish is the finish of the enrol command. Only the installed build has
// one: it restarts the Windows service and waits for it. Every other build
// prints how to start the collector instead, so it has none.
func enrolFinish() func(ctx context.Context, cfg platform.Config, saved *identity.Store, dir string, stdout, stderr io.Writer) error {
	return nil
}

// enrolReady is what the enrol command checks before it asks for the code. Only the
// installed build has a service that must be there.
func enrolReady() func() error { return nil }
