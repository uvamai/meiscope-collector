// Command broken stands for a new version of the collector that accepts what is on
// the machine and then cannot make its service ready.
package main

import (
	"os"
	"slices"
)

func main() {
	if !slices.Equal(os.Args[1:], []string{"service", "check"}) {
		os.Exit(1)
	}
}
