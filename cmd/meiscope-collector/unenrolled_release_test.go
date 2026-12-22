//go:build !devcredentials

package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
)

// refusedAsNotEnrolled fails unless err is the release build's refusal to
// submit without an identity in dir.
func refusedAsNotEnrolled(t *testing.T, name, dir string, err error) {
	t.Helper()
	if err == nil {
		t.Errorf("%s went on without an identity", name)
		return
	}
	for _, want := range []string{
		"this host is not enrolled (no identity in " + dir + ")", "only with the collector certificate", "pinned connection",
		`run "meiscope-collector enrol"`, "unset MEISCOPE_CORE_URL for a dry run",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %q lacks %q", name, err, want)
		}
	}
}

// TestReleaseBuildNeverSubmitsWithoutAnIdentity: with MEISCOPE_CORE_URL set
// and no identity in the state directory, adapter run, ct-poll and run (with
// a scope file) stop with an error before any network call. The core's CA is
// trusted by every client the commands used to fall back to, so a request
// would arrive if one were made.
func TestReleaseBuildNeverSubmitsWithoutAnIdentity(t *testing.T) {
	core := enroltest.NewCore(t)
	var ctCalls atomic.Int32
	cs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		ctCalls.Add(1)
		_, _ = w.Write([]byte("[]"))
	}))
	t.Cleanup(cs.Close)
	f := newProbeFixture(t)
	f.writeScope(t, 1, nil)
	dir := t.TempDir()
	env := f.env(map[string]string{
		envStateDir: dir, "MEISCOPE_CORE_URL": core.URL, "MEISCOPE_CA_BUNDLE": core.CAFile(t.TempDir()),
		"MEISCOPE_HEALTH_ADDR": "127.0.0.1:0", "MEISCOPE_LOG_FORMAT": "text", "MEISCOPE_FEATURE_LOCAL_STORE_V1": "true",
		"MEISCOPE_CT_DOMAINS": "owned.example", "MEISCOPE_CT_CERTSPOTTER_URL": cs.URL, "MEISCOPE_CT_CRTSH_FALLBACK": "false",
	})
	// run serves until its context ends when it does not refuse.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var out, errb bytes.Buffer

	refusedAsNotEnrolled(t, "adapter run", dir,
		adapterCmd(ctx, []string{"run", "--config", writeConfig(t)}, &out, &errb, env, adapterTestDeps(nil)))
	refusedAsNotEnrolled(t, "ct-poll", dir, ctPollCmd(ctx, nil, &out, &errb, env, testDeps(core.Client())))
	refusedAsNotEnrolled(t, "run", dir, runCmd(ctx, nil, &out, &errb, env))
	if code := run(ctx, []string{"run"}, &out, &errb, env); code != 1 {
		t.Errorf("run: exit code %d, want 1", code)
	}

	if n := core.TotalRequests(); n != 0 {
		t.Errorf("%d requests reached the core", n)
	}
	if n := ctCalls.Load(); n != 0 {
		t.Errorf("%d requests reached the CT service", n)
	}
	if n := f.conns.Load(); n != 0 {
		t.Errorf("%d probe connections were made", n)
	}
	if out.Len() != 0 {
		t.Errorf("observations on stdout:\n%s", out.String())
	}
}
