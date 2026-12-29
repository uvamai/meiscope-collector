package main

import (
	"fmt"
	"strings"

	"github.com/uvamai/meiscope-collector/internal/advice"
)

// notElevated is the error for a command that needs more rights than it has:
// it says to run it elevated. The reason err may already end with a full stop;
// one full stop is kept between it and the command.
func notElevated(err error) error {
	return fmt.Errorf("%s. Run the command %s", strings.TrimSuffix(err.Error(), "."), advice.Elevate("windows"))
}
