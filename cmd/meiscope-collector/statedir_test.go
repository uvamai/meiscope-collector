package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
)

// TestCommandsStopWhenTheStateDirectoryCannotBeRead: a state directory that
// cannot be examined is not "not enrolled" (S23-1). enrol, run, adapter run
// and ct-poll stop with an error that names the directory, and nothing
// reaches the core, although the core's CA is trusted by every client the
// commands could fall back to.
func TestCommandsStopWhenTheStateDirectoryCannotBeRead(t *testing.T) {
	core := enroltest.NewCore(t)
	tmp := t.TempDir()
	// A NUL in the path cannot be looked up on any platform; a directory
	// that another user may not read (Unix) takes the same branch.
	bad := filepath.Join(tmp, "state\x00dir")
	cs, _ := fakeCTServices(t)
	env := map[string]string{
		envStateDir: bad, "MEISCOPE_CORE_URL": core.URL, "MEISCOPE_CA_BUNDLE": core.CAFile(tmp), envCollectorName: enroltest.Name,
		"MEISCOPE_HEALTH_ADDR": "127.0.0.1:0", "MEISCOPE_LOG_FORMAT": "text", "MEISCOPE_FEATURE_LOCAL_STORE_V1": "true",
		"MEISCOPE_CT_CERTSPOTTER_URL": cs.URL, "MEISCOPE_CT_CRTSH_FALLBACK": "false",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var out, errb bytes.Buffer
	errs := map[string]error{
		"adapter run": adapterCmd(ctx, []string{"run", "--config", writeConfig(t)}, &out, &errb, envOf(env), adapterTestDeps(nil)),
		"ct-poll":     ctPollCmd(ctx, nil, &out, &errb, envOf(env), testDeps(core.Client())),
		"run":         runCmd(ctx, nil, &out, &errb, envOf(env)),
	}
	_, _, errs["enrol"] = runEnrol(t, envOf(env), "", "--token", "mse1_unreadable")
	for name, err := range errs {
		// The mode can be in what cannot be read, so the commands that collect
		// show nothing of it, not even the path.
		if err == nil || !strings.Contains(err.Error(), "could not be read") || strings.Contains(err.Error(), bad) != (name == "enrol") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if strings.Contains(errb.String(), "not enrolled") || out.Len() != 0 {
		t.Errorf("stdout %q, stderr %q", out.String(), errb.String())
	}
	if n := core.TotalRequests(); n != 0 {
		t.Errorf("%d requests reached the core", n)
	}
}
