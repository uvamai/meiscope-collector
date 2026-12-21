package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
)

// TestRunWithoutIdentityOrScopeServesHealthAndWarns: a service started
// before "enrol" does not crash-loop. With no identity and no scope file run
// serves /healthz until stopped, says once that it is not enrolled and what
// to do, and calls nothing, with or without MEISCOPE_CORE_URL.
func TestRunWithoutIdentityOrScopeServesHealthAndWarns(t *testing.T) {
	core := enroltest.NewCore(t)
	dir := t.TempDir()
	for _, coreURL := range []string{core.URL, ""} {
		env := envOf(map[string]string{
			envStateDir: dir, "MEISCOPE_CORE_URL": coreURL, "MEISCOPE_HEALTH_ADDR": "127.0.0.1:0", "MEISCOPE_LOG_FORMAT": "text",
		})
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		var out, errb bytes.Buffer
		err := runCmd(ctx, nil, &out, &errb, env)
		cancel()
		if err != nil {
			t.Fatalf("core URL %q: %v\n%s", coreURL, err, errb.String())
		}
		log := errb.String()
		if strings.Count(log, "this collector is not enrolled (no identity in ") != 1 ||
			!strings.Contains(log, "nothing is collected or sent") || !strings.Contains(log, `run \"meiscope-collector enrol\"`) ||
			!strings.Contains(log, "collector started") {
			t.Fatalf("core URL %q: log\n%s", coreURL, log)
		}
	}
	if n := core.TotalRequests(); n != 0 {
		t.Fatalf("%d requests reached the core", n)
	}
}
