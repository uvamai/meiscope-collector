package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/build"
	"go/token"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/ct"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/submit"
	"github.com/uvamai/meiscope-collector/internal/submit/submittest"
)

// offerMode turns the switch for metadata-only mode on for one test. The test
// does not run in parallel.
func offerMode(t *testing.T) {
	t.Helper()
	metadataOnlyOffered = true
	t.Cleanup(func() { metadataOnlyOffered = false })
}

// setUpMode sets metadata-only mode up in dir as a command would, and returns
// the settings that go with it.
func setUpMode(t *testing.T, dir string) (key privacy.Key, settings map[string]string) {
	t.Helper()
	key = privacy.NewKey()
	setMark(t, dir, key.ID())
	storeHostnameKey(t, dir, key.Text())
	return key, map[string]string{envPrivacyMode: modeMetadataOnly}
}

// TestTheModeIsNotOffered: the switch is off, and no code of the program turns
// it on.
func TestTheModeIsNotOffered(t *testing.T) {
	if metadataOnlyOffered {
		t.Error("the switch is on")
	}
	c := readProgram(t, build.Default)
	uses := 0
	for _, f := range c.files[thisCommand] {
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.Ident:
				if n.Name == "metadataOnlyOffered" {
					uses++
				}
			case *ast.AssignStmt:
				for _, e := range n.Lhs {
					if i, ok := e.(*ast.Ident); ok && i.Name == "metadataOnlyOffered" {
						t.Errorf("%s: the switch is set", c.fset.Position(n.Pos()))
					}
				}
			case *ast.ValueSpec:
				// The declaration itself must say false: earlier tests may have
				// set the variable back, so the run-time check above cannot see
				// a shipped "= true".
				for j, nm := range n.Names {
					if nm.Name != "metadataOnlyOffered" || len(n.Values) <= j {
						continue
					}
					if i, ok := n.Values[j].(*ast.Ident); !ok || i.Name != "false" {
						t.Errorf("%s: the switch is not declared false", c.fset.Position(n.Pos()))
					}
				}
			case *ast.UnaryExpr:
				if i, ok := n.X.(*ast.Ident); ok && n.Op == token.AND && i.Name == "metadataOnlyOffered" {
					t.Errorf("%s: the switch can be set from elsewhere", c.fset.Position(n.Pos()))
				}
			}
			return true
		})
	}
	if uses < 2 {
		t.Errorf("the switch is used %d times", uses)
	}
}

// TestCommandsInTheMode: with the switch on a command collects, sends hashes,
// and shows no name in its log, not even at debug level. What it reads after it
// has the lock decides, and its last error follows.
func TestCommandsInTheMode(t *testing.T) {
	offerMode(t)
	for name, run := range map[string]func(t *testing.T, f *enrolledFixture, settings map[string]string, stderr io.Writer) error{
		"adapter run": func(t *testing.T, f *enrolledFixture, settings map[string]string, stderr io.Writer) error {
			return adapterCmd(context.Background(), []string{"run", "--config", writeConfig(t)}, io.Discard, stderr, f.adapterEnv(settings), adapterTestDeps(nil))
		},
		"ct-poll": func(t *testing.T, f *enrolledFixture, settings map[string]string, stderr io.Writer) error {
			return ctPollCmd(context.Background(), nil, io.Discard, stderr, f.ctEnv(t, settings), testDeps(nil))
		},
	} {
		f := newSubmitFixture(t)
		f.core.Submit.SetDomains("owned.example")
		_, settings := setUpMode(t, f.dir)
		settings["MEISCOPE_LOG_LEVEL"] = "debug"
		var stderr bytes.Buffer
		if err := run(t, f, settings, &stderr); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, stderr.String())
		}
		wire := fmt.Sprintf("%s", f.core.Submit.Batches())
		if !strings.Contains(wire, `"h1:`) || len(f.core.Submit.Errors()) != 0 {
			t.Errorf("%s: sent %s", name, wire)
		}
		if s := stderr.String(); s == "" || strings.Contains(s, "example") || strings.Contains(s, f.dir) {
			t.Errorf("%s: log %s", name, s)
		}
		// The core refuses the next one with a text of its own.
		stderr.Reset()
		f.core.Fail(submit.OwnedDomainsPath, http.StatusUnprocessableEntity)
		f.core.Fail(submit.ObservationsPath, http.StatusUnprocessableEntity)
		err := run(t, f, settings, &stderr)
		if name == "ct-poll" && err == nil || err != nil && strings.Contains(err.Error()+stderr.String(), "example") {
			t.Errorf("%s, refused: %v, log %s", name, err, stderr.String())
		}
	}
}

// TestADomainIsHashedInTheLog: the log uses the key of the mode, so that a line
// can be matched with what the core shows.
func TestADomainIsHashedInTheLog(t *testing.T) {
	offerMode(t)
	f := newSubmitFixture(t)
	f.core.Submit.SetDomains("owned.example")
	key, settings := setUpMode(t, f.dir)
	settings["MEISCOPE_CT_CERTSPOTTER_URL"] = "http://127.0.0.1:1"
	p, err := privacy.MetadataOnly(key)
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	_ = ctPollCmd(context.Background(), nil, io.Discard, &stderr, f.ctEnv(t, settings), testDeps(nil))
	if s := stderr.String(); !strings.Contains(s, "domain="+p.ShowHost("owned.example")) || strings.Contains(s, "owned.example") {
		t.Errorf("log %s", s)
	}
}

// toFake sends every request to the CT service at url, whatever host it names.
type toFake struct{ url string }

func (f toFake) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.URL.Host = strings.TrimPrefix(f.url, "http://")
	return http.DefaultTransport.RoundTrip(r)
}

// TestALossIsToldOnce: what has no form in the mode is in the log and in the
// totals when it is final. A core that refuses is asked again with the same
// observations, so nothing is lost by then.
func TestALossIsToldOnce(t *testing.T) {
	ctx := context.Background()
	mode := inMode(hashingPolicy(t))
	for name, start := range map[string]func(t *testing.T, log *slog.Logger) (core *submittest.Core, send func() error){
		"adapter": func(t *testing.T, log *slog.Logger) (*submittest.Core, func() error) {
			core, sub := coreFor(t, mode)
			d := directSink{mode: mode, sub: sub, sw: &coreSwitch{log: log}, log: log}
			return core, func() error { return d.Enqueue(ctx, markedObservations()) }
		},
		"CT": func(t *testing.T, log *slog.Logger) (*submittest.Core, func() error) {
			core, sub := coreFor(t, mode)
			core.SetDomains("owned.example")
			cs, _ := fakeCTServices(t)
			// The name of the service is no host name, so there is no hash of it.
			env := map[string]string{"MEISCOPE_CT_CERTSPOTTER_URL": "http://-ct-", "MEISCOPE_CT_CRTSH_FALLBACK": "false"}
			cfg, err := ct.LoadConfig(func(k string) string { return env[k] })
			if err != nil {
				t.Fatal(err)
			}
			deps := testDeps(nil)
			deps.rt = toFake{cs.URL}
			poller, st, err := ctSetup(cfg, deps, nil, log)
			if err != nil {
				t.Fatal(err)
			}
			return core, func() error { return pollOnce(ctx, poller, st, "", mode, sub, "", io.Discard, log) }
		},
		"dry run": func(_ *testing.T, log *slog.Logger) (*submittest.Core, func() error) {
			return nil, func() error { return writeDryRun(ctx, io.Discard, mode, markedObservations(), "", log) }
		},
	} {
		var out bytes.Buffer
		core, send := start(t, slog.New(slog.NewTextHandler(&out, nil)))
		total := func() (n int64) {
			for _, r := range privacy.DroppedTotals() {
				n += r
			}
			return n
		}
		before := total()
		if core != nil {
			core.FailNext(http.StatusUnprocessableEntity)
			if err := send(); err == nil || total() != before || strings.Contains(out.String(), privacy.DroppedMessage) {
				t.Errorf("%s, refused: %v, %d in the totals, log %s", name, err, total()-before, out.String())
			}
		}
		if err := send(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if n := strings.Count(out.String(), privacy.DroppedMessage); n != 1 || total() == before {
			t.Errorf("%s: told %d times, %d in the totals, log %s", name, n, total()-before, out.String())
		}
	}
}

// TestBaselineInTheMode: the names that are missing are printed as hashes, and
// as they are without the mode.
func TestBaselineInTheMode(t *testing.T) {
	offerMode(t)
	dir := newEnrolledFixture(t, clock.System{}, 0).dir
	cs, crt := fakeCTServices(t)
	run := func(settings map[string]string, args ...string) string {
		t.Helper()
		env := map[string]string{envStateDir: dir, "MEISCOPE_CT_CERTSPOTTER_URL": cs.URL, "MEISCOPE_CT_CRTSH_URL": crt.URL}
		for k, v := range settings {
			env[k] = v
		}
		var out bytes.Buffer
		if err := ctBaselineCmd(context.Background(), append([]string{"--domain", "owned.example"}, args...), &out, io.Discard, envOf(env), testDeps(nil)); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	plainText, plainJSON := run(nil), run(nil, "--json")
	_, settings := setUpMode(t, dir)
	text, asJSON := run(settings), run(settings, "--json")
	if strings.Contains(text+asJSON, "owned") || !strings.Contains(text, "domain:        h1:") || !strings.Contains(asJSON, `"Domain": "h1:`) {
		t.Errorf("in the mode:\n%s%s", text, asJSON)
	}
	if !strings.Contains(plainText, "domain:        owned.example") || strings.Count(plainText, "\n") != strings.Count(text, "\n") || !strings.Contains(plainJSON, "owned.example") {
		t.Errorf("without it:\n%s%s", plainText, plainJSON)
	}
}

// TestStatusInTheMode: GET /status names the mode, the key and how much was left
// out, and its errors have no name in them.
func TestStatusInTheMode(t *testing.T) {
	offerMode(t)
	f := newEnrolledFixture(t, clock.NewFake(time.Now()), 0)
	status := func(rt *enrolledRuntime) (string, map[string]any) {
		t.Helper()
		answer := httptest.NewRecorder()
		rt.handler(http.NotFoundHandler()).ServeHTTP(answer, httptest.NewRequest(http.MethodGet, "/status", nil))
		var all struct {
			Privacy map[string]any `json:"privacy"`
		}
		if err := json.Unmarshal(answer.Body.Bytes(), &all); err != nil {
			t.Fatal(err)
		}
		return answer.Body.String(), all.Privacy
	}
	start := func(settings map[string]string) (*enrolledRuntime, *bytes.Buffer) {
		t.Helper()
		for k, v := range settings {
			f.env[k] = v
		}
		rt := f.runtime(t, platform.Config{})
		var out bytes.Buffer
		rt.log, rt.shown = logIn(privacy.Full(), &out)
		return rt, &out
	}
	failing := fmt.Errorf("zz-marker: %w", context.DeadlineExceeded)
	fail := func(rt *enrolledRuntime) {
		rt.ctPoll = func(context.Context) error { return failing }
		_ = rt.pollCT(context.Background())
	}

	rt, _ := start(nil)
	if _, p := status(rt); p["mode"] != "unknown" || len(p) != 1 {
		t.Errorf("before the mode is read: %v", p)
	}
	rt.loadMode(context.Background())
	fail(rt)
	if text, p := status(rt); p["mode"] != modeFull || len(p) != 1 || !strings.Contains(text, "zz-marker") {
		t.Errorf("full: %s", text)
	}

	key, settings := setUpMode(t, f.dir)
	rt, out := start(settings)
	if !rt.loadMode(context.Background()) || !strings.Contains(out.String(), "key_id="+key.ID()) {
		t.Fatalf("log: %s", out.String())
	}
	fail(rt)
	f.core.Fail(submit.ScopesPath, http.StatusUnprocessableEntity)
	if rt.scopes.Refresh(context.Background()) == nil {
		t.Fatal("the scopes were fetched")
	}
	before := privacy.DroppedTotals()[privacy.NotAllowed]
	if err := rt.sched.submit(context.Background(), markedObservations()); err != nil {
		t.Fatal(err)
	}
	text, p := status(rt)
	dropped, _ := p["dropped"].(map[string]any)
	if p["mode"] != modeMetadataOnly || p["key_id"] != key.ID() || len(dropped) != len(privacy.Reasons()) || dropped["not_allowed"] != float64(before+1) || dropped["too_large"] == nil {
		t.Errorf("metadata only: %v", p)
	}
	if strings.Contains(text, "zz-marker") || !strings.Contains(text, `"last_error": "context deadline exceeded"`) || !strings.Contains(text, `"last_error": "the answer was HTTP 422"`) || strings.Contains(text, key.Text()) {
		t.Errorf("metadata only: %s", text)
	}
}

// TestGoLogsThroughTheHandler: the HTTP client of Go writes to the standard
// logger what a server sent that nobody asked for. A real command takes that
// into its own log.
func TestGoLogsThroughTheHandler(t *testing.T) {
	was, wasFlags, wasPrefix, wasOut := os.Stderr, log.Flags(), log.Prefix(), log.Writer()
	t.Cleanup(func() {
		os.Stderr = was
		log.SetFlags(wasFlags)
		log.SetPrefix(wasPrefix)
		log.SetOutput(wasOut)
	})
	file, err := os.Create(filepath.Join(t.TempDir(), "stderr")) //nolint:gosec // a file of the test
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	os.Stderr = file
	_, shown, err := newLog(file, platform.Config{LogLevel: "info", LogFormat: "text"}, envOf(map[string]string{envStateDir: t.TempDir()}))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []privacy.Policy{privacy.Full(), hashingPolicy(t)} {
		shown.set(p)
		if err := file.Truncate(0); err != nil {
			t.Fatal(err)
		}
		unasked(t)
		var text []byte
		for range 100 {
			if text, err = os.ReadFile(file.Name()); err != nil || len(text) != 0 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if s := string(text); !strings.Contains(s, "a part of Go reported an error") || strings.Contains(s, "zz-marker") != (p.Epoch() == privacy.ClearEpoch) {
			t.Errorf("%s: %v, %s", p, err, s)
		}
	}
}

// unasked asks a server that answers and then says more on the same connection.
func unasked(t *testing.T) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	answered := make(chan struct{})
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		if _, err := http.ReadRequest(bufio.NewReader(c)); err != nil {
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
		<-answered
		_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nServer: a.zz-marker.example\r\n\r\n")
	}()
	client := &http.Client{Transport: &http.Transport{}}
	defer client.CloseIdleConnections()
	r, err := client.Get("http://" + l.Addr().String()) //nolint:noctx // a server of the test
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, r.Body)
	_ = r.Body.Close()
	time.Sleep(50 * time.Millisecond) // the connection is idle now
	close(answered)
	time.Sleep(200 * time.Millisecond)
}

// TestInstancesHaveNumbers: a log or an error that hides the name of an adapter
// instance has its place in the file.
func TestInstancesHaveNumbers(t *testing.T) {
	file := filepath.Join(t.TempDir(), "adapters.json")
	load := func(text string) error {
		t.Helper()
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := loadAdapterConfigs(file, nil)
		return err
	}
	const good = `{"name":"zz-marker","adapter":"zz-other"}`
	for text, want := range map[string]string{
		`{`:                                   "the file with the adapter instances cannot be used",
		`[` + good + `,{"name":"zz marker"}]`: "instance 2 in the file with the adapter instances cannot be used",
		`[` + good + `,` + good + `]`:         "instance 2 in the file with the adapter instances cannot be used",
		`[{"name":"zz-marker","adapter":"osquery","settings":{"zz":""}}]`: "instance 1 in the file with the adapter instances cannot be used",
	} {
		if err := load(text); err == nil || errorText(err) != want || want[:8] == "instance" && !strings.Contains(err.Error(), want[:10]) {
			t.Errorf("%s: %v, %q", text, err, errorText(err))
		}
	}
	if err := load(`[` + good + `,{"name":"b","adapter":"zz-other"}]`); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	deps := adapterTestDeps(nil)
	_ = adapterCmd(context.Background(), []string{"run", "--config", file, "b"}, io.Discard, &out, envOf(map[string]string{envStateDir: t.TempDir(), "MEISCOPE_LOG_FORMAT": "text"}), deps)
	if s := out.String(); !strings.Contains(s, "instance=b instance_number=2 adapter=unknown") || strings.Contains(s, "instance_number=1") {
		t.Errorf("log: %s", s)
	}
}
