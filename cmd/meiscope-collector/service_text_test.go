package main

import (
	"errors"
	"testing"
)

// TestNotElevatedKeepsOneFullStop: the elevated message has one full stop
// between the reason and the command, whether the reason itself ends with one.
func TestNotElevatedKeepsOneFullStop(t *testing.T) {
	const want = "Access is denied. Run the command in a PowerShell window opened as administrator"
	for name, in := range map[string]string{
		"a reason with a full stop": "Access is denied.",
		"a reason without one":      "Access is denied",
	} {
		t.Run(name, func(t *testing.T) {
			if got := notElevated(errors.New(in)).Error(); got != want {
				t.Errorf("%q, want %q", got, want)
			}
		})
	}
}
