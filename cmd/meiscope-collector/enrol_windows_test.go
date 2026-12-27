package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/winsec/winsectest"
)

// TestEnrolKeepsTheCodeForAWrongDirectory: enrol stops before it asks the
// core, and leaves the directory as it was.
func TestEnrolKeepsTheCodeForAWrongDirectory(t *testing.T) {
	for name, c := range map[string]struct {
		make func(base, state string)
		want string
	}{
		"open to everybody": {func(_, state string) { winsectest.Mkdir(t, state, winsectest.Loose) }, "S-1-1-0"},
		"junction": {func(base, state string) {
			winsectest.Mkdir(t, filepath.Join(base, "other"), winsectest.Admin)
			winsectest.Junction(t, state, filepath.Join(base, "other"))
		}, "a link"},
		"a directory in place of a file": {func(_, state string) {
			winsectest.Mkdir(t, state, winsectest.Admin)
			winsectest.Mkdir(t, filepath.Join(state, "ca.pem"), winsectest.Admin)
		}, "a directory named ca.pem"},
	} {
		t.Run(name, func(t *testing.T) {
			core := enroltest.NewCore(t)
			base := winsectest.Dir(t)
			own := enrolEnv(core, t.TempDir())
			state := filepath.Join(base, "state")
			c.make(base, state)
			before := winsectest.Rights(t, state)
			entries, err := os.ReadDir(state)
			if err != nil {
				t.Fatal(err)
			}
			err = enrolKeepsTheCode(t, core, func(k string) string {
				if k == envStateDir {
					return state
				}
				return own(k)
			})
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("%v, want %q", err, c.want)
			}
			after, err := os.ReadDir(state)
			if err != nil || len(after) != len(entries) || winsectest.Rights(t, state) != before {
				t.Errorf("changed: %v, %v", after, err)
			}
		})
	}
}
