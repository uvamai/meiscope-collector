package main

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/adapter"
	"github.com/uvamai/meiscope-collector/internal/adapter/fixture"
	"github.com/uvamai/meiscope-collector/internal/buffer"
	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/submit"
	"github.com/uvamai/meiscope-collector/internal/submit/submittest"
)

// recordedSource answers with the recorded exchanges in dir, and any token
// request with a made-up token.
type recordedSource struct {
	t   *testing.T
	dir string
}

func (r recordedSource) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host == "login.microsoftonline.com" {
		return &http.Response{
			StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Request: req,
			Body: io.NopCloser(strings.NewReader(`{"token_type":"Bearer","expires_in":3599,"access_token":"synthetic"}`)),
		}, nil
	}
	tr, err := fixture.Load(r.dir)
	if err != nil {
		r.t.Fatal(err)
	}
	return tr.RoundTrip(req)
}

// TestCoreSwitchForEveryLocalStoreCursor: each adapter that emits store or
// file observations has a cursor of its own kind (log offsets, fetch times,
// the time of the last full read; TestCoreSwitchOffThenOnLosesNothing has the
// file digests). For each, two cycles against a core with its switch off lose
// nothing: after the switch is on the core holds what it would have held.
func TestCoreSwitchForEveryLocalStoreCursor(t *testing.T) {
	for name, tc := range map[string]struct {
		dir string // recorded exchanges
		cfg adapter.Config
	}{
		"logsink": {cfg: adapter.Config{Name: "a", Adapter: "osquery", Settings: map[string]string{
			"mode": "logsink", "dir": repoFile("testdata", "adapters", "osquery", "logsink"),
		}}},
		"fleet": {dir: fixture.Dir("osquery", "fleet"), cfg: adapter.Config{Name: "a", Adapter: "osquery", Settings: map[string]string{
			"mode": "fleet", "url": "https://fleet.example.test", "per_page": "2", "rate_per_second": "100",
			"queries": "meiscope_certificates_posix,meiscope_certificates_windows,meiscope_keystores_posix",
		}, Credentials: map[string]string{"api_token": "synthetic"}}},
		"defender": {dir: fixture.Dir("azure", "defender"), cfg: adapter.Config{Name: "a", Adapter: "defender_tvm", Settings: map[string]string{
			"tenant_id": "11111111-2222-3333-4444-555555555555", "client_id": "11111111-2222-3333-4444-666666666666", "page_size": "2",
		}, Credentials: map[string]string{"client_secret": "synthetic"}}},
	} {
		// run is one cycle per entry of switches and returns the core.
		run := func(t *testing.T, buffered bool, switches ...bool) *submittest.Core {
			t.Helper()
			core, err := submittest.NewCore()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(core.Close)
			clk := clock.NewFake(time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC))
			sub, err := submit.New(core.URL, core.Client(), privacy.Full(), submit.WithClock(clk))
			if err != nil {
				t.Fatal(err)
			}
			var buf *buffer.Buffer
			if buffered {
				if buf, err = buffer.Open(buffer.Options{Dir: t.TempDir(), Policy: privacy.Full(), Key: credential.NewSecret(strings.Repeat("\x07", buffer.KeySize)), Clock: clk}); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = buf.Close() })
			}
			env := adapter.Env{
				HTTP: &http.Client{Transport: recordedSource{t, tc.dir}}, Creds: staticCreds{"synthetic": "synthetic"},
				Clock: clk, Log: quietLog(), Features: adapter.Features{LocalStoreV1: true},
			}
			cursors, _ := adapter.LoadCursors("", "full")
			sw := &coreSwitch{log: quietLog()}
			for i, on := range switches {
				core.SetLocalStore(on)
				if err := adapterCycle(context.Background(), env, []adapter.Config{tc.cfg}, cursors, inMode(privacy.Full()), sub, buf, sw, io.Discard, quietLog()); err != nil {
					t.Fatalf("cycle %d: %v", i+1, err)
				}
				if !on && (len(core.Rejected()) == 0 || len(core.Accepted()) != 0) {
					t.Fatalf("cycle %d with the switch off: %d rejected, %d stored", i+1, len(core.Rejected()), len(core.Accepted()))
				}
			}
			return core
		}
		for path, buffered := range map[string]bool{"buffered": true, "direct": false} {
			t.Run(name+"/"+path, func(t *testing.T) {
				want := len(run(t, buffered, true).Accepted())
				core := run(t, buffered, false, false, true, true)
				if got := len(core.Accepted()); want == 0 || got != want || core.Duplicates() != 0 {
					t.Fatalf("the core holds %d observations and saw %d duplicates, want %d and 0", got, core.Duplicates(), want)
				}
				t.Logf("%d observations", want)
			})
		}
	}
}
