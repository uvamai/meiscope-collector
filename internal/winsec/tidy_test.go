package winsec

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"
)

// tidy cleans up with a tool of the system that can fail by itself. It tries
// twice and only logs what went wrong: what a test has to show is decided
// before.
func tidy(logf func(format string, a ...any), what string, pause time.Duration, do func() error) {
	for try := 1; try <= 2; try++ {
		err := do()
		if err == nil {
			return
		}
		logf("%s, try %d: %v", what, try, err)
		if try == 1 {
			time.Sleep(pause)
		}
	}
}

func TestTidy(t *testing.T) {
	crash := errors.New("exit status 0xc0000374")
	for _, c := range []struct {
		name   string
		errs   []error
		logged []string
	}{
		{"works", []error{nil}, nil},
		{"works the second time", []error{crash, nil}, []string{"detach, try 1: exit status 0xc0000374"}},
		{"never works", []error{crash, crash}, []string{"detach, try 1: exit status 0xc0000374", "detach, try 2: exit status 0xc0000374"}},
	} {
		tries := 0
		var logged []string
		tidy(func(format string, a ...any) { logged = append(logged, fmt.Sprintf(format, a...)) }, "detach", 0, func() error {
			tries++
			if tries > len(c.errs) {
				t.Fatalf("%s: try %d", c.name, tries)
			}
			return c.errs[tries-1]
		})
		if tries != len(c.errs) || !slices.Equal(logged, c.logged) {
			t.Errorf("%s: %d tries, logged %q", c.name, tries, logged)
		}
	}
}
