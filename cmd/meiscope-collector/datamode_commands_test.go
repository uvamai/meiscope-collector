package main

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/submit"
)

// TestOneOffCommandsFailOnAServerTooOld: a one-off adapter run and ct-poll end
// with an error, not with success, when the core answers without the data-mode
// header (it is older than the header).
func TestOneOffCommandsFailOnAServerTooOld(t *testing.T) {
	run := map[string]func(t *testing.T, f *enrolledFixture, stderr io.Writer) error{
		"adapter run": func(t *testing.T, f *enrolledFixture, stderr io.Writer) error {
			return adapterCmd(context.Background(), []string{"run", "--config", writeConfig(t)}, io.Discard, stderr, f.adapterEnv(nil), adapterTestDeps(nil))
		},
		"ct-poll": func(t *testing.T, f *enrolledFixture, stderr io.Writer) error {
			return ctPollCmd(context.Background(), nil, io.Discard, stderr, f.ctEnv(t, nil), testDeps(nil))
		},
	}
	for name, c := range run {
		t.Run(name, func(t *testing.T) {
			f := newSubmitFixture(t)
			f.core.Submit.SetDomains("owned.example")
			f.core.SetDataMode("") // no header: the core is older than the header
			var stderr bytes.Buffer
			err := c(t, f, &stderr)
			if err == nil {
				t.Fatal("the command succeeded against a core without the header")
			}
			if !strings.Contains(err.Error(), modeServerTooOldMessage) {
				t.Errorf("the error does not say the server is too old: %v", err)
			}
			// Nothing reached the core's observations endpoint.
			if n := f.core.Requests(submit.ObservationsPath); n != 0 {
				t.Errorf("%d observation batches were sent to a too-old core", n)
			}
		})
	}
}
