package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/platform"
)

func credEnv(dir string) func(string) string {
	return envOf(map[string]string{
		"MEISCOPE_CREDENTIAL_FILE":     filepath.Join(dir, "c.age"),
		"MEISCOPE_CREDENTIAL_KEY_FILE": filepath.Join(dir, "id.txt"),
		envStateDir:                    filepath.Join(dir, "state"),
	})
}

func TestCredentialCmdInProcess(t *testing.T) {
	dir := t.TempDir()
	getenv := credEnv(dir)
	var out, errb bytes.Buffer
	call := func(stdin string, args ...string) error {
		out.Reset()
		errb.Reset()
		return credentialCmd(context.Background(), args, strings.NewReader(stdin), &out, &errb, getenv)
	}
	if err := call("", "init"); err != nil || !strings.Contains(out.String(), "identity file") {
		t.Fatalf("init: %v %s", err, out.String())
	}
	if err := call("", "init"); err == nil {
		t.Fatal("init overwrote the identity")
	}
	if err := call("synthetic-value-1\r\n", "set", "fleet_api_token"); err != nil || strings.Contains(out.String(), "synthetic-value-1") {
		t.Fatalf("set: %v %s", err, out.String())
	}
	if err := call("", "list"); err != nil || strings.TrimSpace(out.String()) != "file   fleet_api_token" {
		t.Fatalf("list: %v %q", err, out.String())
	}
	src, ok, err := fileSource(getenv)
	if !ok || err != nil {
		t.Fatal("file source not configured")
	}
	if s, err := src.Get(context.Background(), "fleet_api_token"); err != nil || s.Reveal() != "synthetic-value-1" {
		t.Fatalf("value stored with the CRLF stripped: %v", err)
	}
	for name, args := range map[string][]string{
		"no subcommand": {}, "unknown": {"frobnicate"}, "set without ref": {"set"}, "set bad ref": {"set", "Bad Ref"},
	} {
		if err := call("v\n", args...); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := call("", "set", "empty_value"); err == nil {
		t.Error("an empty value was stored")
	}
	// Not configured.
	if err := credentialCmd(context.Background(), []string{"list"}, strings.NewReader(""), &out, &errb, envOf(nil)); err == nil || !strings.Contains(err.Error(), "MEISCOPE_CREDENTIAL_FILE") {
		t.Errorf("unconfigured: %v", err)
	}
}

func TestDefaultCredentialSourceUsesTheFileWhenConfigured(t *testing.T) {
	dir := t.TempDir()
	getenv := credEnv(dir)
	if err := credential.InitIdentity(filepath.Join(dir, "id.txt")); err != nil {
		t.Fatal(err)
	}
	src, _, _ := fileSource(getenv)
	if err := src.Set("api_token", "v1"); err != nil {
		t.Fatal(err)
	}
	get := func(getenv func(string) string) (credential.Secret, error) {
		src, err := defaultCredentialSource(getenv)
		if err != nil {
			t.Fatal(err)
		}
		return src.Get(context.Background(), "api_token")
	}
	if s, err := get(getenv); err != nil || s.Reveal() != "v1" {
		t.Fatalf("%v", err)
	}
	// The development build falls back to the environment; a release build to nothing.
	if _, err := get(envOf(nil)); err == nil {
		t.Fatal("a credential came from nowhere")
	}
}

func TestReceiverCmd(t *testing.T) {
	var errb bytes.Buffer
	deps := adapterTestDeps(nil)
	if err := receiverCmd(context.Background(), []string{"run"}, &errb, envOf(nil), deps); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("the receiver must be disabled by default: %v", err)
	}
	if err := receiverCmd(context.Background(), nil, &errb, envOf(nil), deps); err == nil {
		t.Fatal("no subcommand accepted")
	}
	bad := envOf(map[string]string{"MEISCOPE_RECEIVER_ENABLED": "true", "MEISCOPE_RECEIVER_ADDR": "0.0.0.0:9100", "MEISCOPE_RECEIVER_DIR": t.TempDir(), "MEISCOPE_RECEIVER_TOKEN_REF": "push_token"})
	if err := receiverCmd(context.Background(), []string{"run"}, &errb, bad, deps); err == nil || !strings.Contains(err.Error(), "every interface") {
		t.Fatalf("0.0.0.0 must be refused at config load: %v", err)
	}
	if code := run(context.Background(), []string{"receiver", "run"}, &bytes.Buffer{}, &errb, envOf(nil)); code != 1 {
		t.Fatalf("exit %d", code)
	}
}

// TestReceiverCmdServesAndStops starts the enabled receiver on a free
// loopback port, pushes one event with the bearer token, and stops it.
func TestReceiverCmdServesAndStops(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	spool := t.TempDir()
	env := envOf(map[string]string{
		"MEISCOPE_RECEIVER_ENABLED": "true", "MEISCOPE_RECEIVER_ADDR": addr, "MEISCOPE_RECEIVER_DIR": spool,
		"MEISCOPE_RECEIVER_TOKEN_REF": "push_token", "MEISCOPE_LOG_FORMAT": "text",
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	var errb bytes.Buffer
	go func() {
		done <- receiverCmd(ctx, []string{"run"}, &errb, env, adapterTestDeps(staticCreds{"push_token": "synthetic-push-token"}))
	}()
	ev := `{"name":"pack_meiscope_meiscope_keystores_posix","hostIdentifier":"app01.example.test","columns":{"path":"/opt/a.pfx","size":"1","sha256":"` + strings.Repeat("a", 64) + `"}}`
	var status int
	for i := 0; i < 50; i++ {
		req, _ := http.NewRequest(http.MethodPost, "http://"+addr, strings.NewReader(ev))
		req.Header.Set("Authorization", "Bearer synthetic-push-token")
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			status = resp.StatusCode
			_ = resp.Body.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("receiver: %v\n%s", err, errb.String())
	}
	if status != http.StatusNoContent {
		t.Fatalf("status %d\n%s", status, errb.String())
	}
	if ents, _ := os.ReadDir(spool); len(ents) != 1 {
		t.Fatalf("spool %v", ents)
	}
	if strings.Contains(errb.String(), "synthetic-push-token") {
		t.Fatal("the token is in the log")
	}
}

// TestHalfConfiguredCredentialFileStopsTheCommand: one of the two settings
// without the other is a mistake every command reports, not "no credential".
func TestHalfConfiguredCredentialFileStopsTheCommand(t *testing.T) {
	for _, only := range []string{"MEISCOPE_CREDENTIAL_FILE", "MEISCOPE_CREDENTIAL_KEY_FILE"} {
		env := map[string]string{
			only: "/nonexistent/x", "MEISCOPE_CT_DOMAINS": "owned.example", "MEISCOPE_STATE_DIR": filepath.Join(t.TempDir(), "state"),
			"MEISCOPE_RECEIVER_ENABLED": "true", "MEISCOPE_RECEIVER_ADDR": "127.0.0.1:9100", "MEISCOPE_RECEIVER_DIR": t.TempDir(), "MEISCOPE_RECEIVER_TOKEN_REF": "push_token",
		}
		cfg := filepath.Join(t.TempDir(), "adapters.json")
		if err := os.WriteFile(cfg, []byte("[]"), 0o600); err != nil {
			t.Fatal(err)
		}
		// A context that has ended: a command that starts anyway stops at once.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		for _, args := range [][]string{{"ct-poll"}, {"ct-baseline", "--domain", "owned.example"}, {"adapter", "run", "--config", cfg}, {"receiver", "run"}, {"credential", "list"}} {
			var out, errb bytes.Buffer
			code := run(ctx, args, &out, &errb, envOf(env))
			if code != 1 || !strings.Contains(errb.String(), "set both MEISCOPE_CREDENTIAL_FILE and MEISCOPE_CREDENTIAL_KEY_FILE") {
				t.Errorf("%s only, %v: exit %d, %s", only, args, code, errb.String())
			}
		}
	}
}

// TestCTPollDoesNotDropAConfiguredKey: with a credential file configured that
// does not exist, the Cert Spotter poll fails and says why; it does not ask
// Cert Spotter as if no key had been set up.
func TestCTPollDoesNotDropAConfiguredKey(t *testing.T) {
	var asked atomic.Int32
	cs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		_, _ = w.Write([]byte("[]"))
	}))
	defer cs.Close()
	env := map[string]string{
		"MEISCOPE_CT_DOMAINS": "owned.example", "MEISCOPE_CT_CERTSPOTTER_URL": cs.URL, "MEISCOPE_CT_CRTSH_FALLBACK": "false",
		"MEISCOPE_CREDENTIAL_FILE": filepath.Join(t.TempDir(), "wrong.age"), "MEISCOPE_CREDENTIAL_KEY_FILE": filepath.Join(t.TempDir(), "id.txt"),
	}
	deps := testDeps(nil)
	deps.creds = defaultCredentialSource
	var out, errb bytes.Buffer
	if err := ctPollCmd(context.Background(), nil, &out, &errb, envOf(env), deps); err != nil {
		t.Fatal(err)
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("%d requests to Cert Spotter without the configured key", n)
	}
	if !strings.Contains(errb.String(), "cert spotter failed") || !strings.Contains(errb.String(), "the credential file does not exist") {
		t.Errorf("the log does not say why: %s", errb.String())
	}
}

// TestCredentialSourceIsBuiltOncePerCommand: all parts of a command share
// one source.
func TestCredentialSourceIsBuiltOncePerCommand(t *testing.T) {
	cs, crt := fakeCTServices(t)
	env := envOf(map[string]string{
		"MEISCOPE_CT_DOMAINS": "owned.example", "MEISCOPE_CT_CERTSPOTTER_URL": cs.URL, "MEISCOPE_CT_CRTSH_URL": crt.URL,
		"MEISCOPE_CT_CRTSH_FALLBACK": "false",
	})
	built := 0
	deps := testDeps(nil)
	deps.creds = func(func(string) string) (credential.Source, error) { built++; return credential.None{}, nil }
	var out, errb bytes.Buffer
	if err := ctPollCmd(context.Background(), nil, &out, &errb, env, deps); err != nil || built != 1 {
		t.Errorf("ct-poll: built %d times, %v", built, err)
	}
	built = 0
	if err := ctBaselineCmd(context.Background(), []string{"--domain", "owned.example"}, &out, &errb, env, deps); err != nil || built != 1 {
		t.Errorf("ct-baseline: built %d times, %v", built, err)
	}
	f := newEnrolledFixture(t, clock.NewFake(time.Date(2026, 11, 21, 0, 0, 0, 0, time.UTC)), 0)
	f.env[envCTInterval] = "1h"
	d := f.deps()
	d.base = nil // built from the egress settings, which take the source too
	built = 0
	d.creds = deps.creds
	d.ct.creds = deps.creds
	if _, err := newEnrolledRuntime(f.getenv, platform.Config{}, quietLog(), d); err != nil || built != 1 {
		t.Errorf("run, enrolled: built %d times, %v", built, err)
	}
	d.creds = func(func(string) string) (credential.Source, error) { return nil, errors.New("wrong settings") }
	if _, err := newEnrolledRuntime(f.getenv, platform.Config{}, quietLog(), d); err == nil || !strings.Contains(err.Error(), "wrong settings") {
		t.Errorf("run, enrolled, with wrong credential settings: %v", err)
	}
}

// TestCredentialSetReadsPipesAndFiles: input that is not a terminal is read as
// it is, without a prompt.
func TestCredentialSetReadsPipesAndFiles(t *testing.T) {
	dir := t.TempDir()
	getenv := credEnv(dir)
	var out, errb bytes.Buffer
	if err := credentialCmd(context.Background(), []string{"init"}, nil, &out, &errb, getenv); err != nil {
		t.Fatal(err)
	}
	set := func(f *os.File) (string, error) {
		errb.Reset()
		if err := credentialCmd(context.Background(), []string{"set", "api_token"}, f, &out, &errb, getenv); err != nil {
			return "", err
		}
		src, _, _ := fileSource(getenv)
		s, err := src.Get(context.Background(), "api_token")
		return s.Reveal(), err
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	_, _ = w.WriteString("from-a-pipe\n")
	_ = w.Close()
	if v, err := set(r); err != nil || v != "from-a-pipe" || errb.Len() != 0 {
		t.Errorf("pipe: %v, stderr %q", err, errb.String())
	}
	p := filepath.Join(dir, "value")
	if err := os.WriteFile(p, []byte("from-a-file"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if v, err := set(f); err != nil || v != "from-a-file" || errb.Len() != 0 {
		t.Errorf("file: %v, stderr %q", err, errb.String())
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = null.Close() }()
	if _, err := set(null); err == nil || !strings.Contains(err.Error(), "empty credential value") {
		t.Errorf("empty input: %v", err)
	}
}

// TestHTTPDebugLogIsRefused: Go's HTTP/2 debug log contains request headers.
func TestHTTPDebugLogIsRefused(t *testing.T) {
	// A context that has ended: a command that starts anyway stops at once.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	state := filepath.Join(t.TempDir(), "state")
	for _, v := range []string{"http2debug=1", "http2debug=2", "madvdontneed=1,http2debug=2", "xhttp2debug=1"} {
		for _, args := range [][]string{{"run"}, {"enrol"}, {"ct-poll"}, {"ct-baseline"}, {"adapter", "list"}, {"receiver", "run"}, {"credential", "list"}} {
			var out, errb bytes.Buffer
			if code := run(ctx, args, &out, &errb, envOf(map[string]string{"GODEBUG": v, "MEISCOPE_STATE_DIR": state})); code != 1 || !strings.Contains(errb.String(), "http2debug") {
				t.Errorf("GODEBUG=%s %v: exit %d, %s", v, args, code, errb.String())
			}
		}
		var out, errb bytes.Buffer
		if code := run(ctx, []string{"version"}, &out, &errb, envOf(map[string]string{"GODEBUG": v, "MEISCOPE_STATE_DIR": state})); code != 0 {
			t.Errorf("GODEBUG=%s version: exit %d, %s", v, code, errb.String())
		}
	}
	var out, errb bytes.Buffer
	if code := run(ctx, []string{"adapter", "list"}, &out, &errb, envOf(map[string]string{"GODEBUG": "madvdontneed=1"})); code != 0 {
		t.Errorf("another GODEBUG setting: exit %d, %s", code, errb.String())
	}
}

// TestCredentialListControlsNoTerminal: the service's user can write the file,
// and root reads the names at a terminal.
func TestCredentialListControlsNoTerminal(t *testing.T) {
	getenv := credEnv(t.TempDir())
	f, _, err := fileSource(getenv)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(credential.InitIdentity(f.IdentityPath), f.Set("api_token", "v")); err != nil {
		t.Fatal(err)
	}
	names := map[string]string{"api_token": "v", "\x1b]0;title\x07": "v", "a\nb": "v", "c\u202ed\u009b": "v", strings.Repeat("x", 5000): "v"}
	plantCredentialFile(t, f, names)
	var out bytes.Buffer
	if err := credentialCmd(context.Background(), []string{"list"}, strings.NewReader(""), &out, io.Discard, getenv); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != len(names) || !slices.Contains(lines, "file   api_token") || !slices.Contains(lines, `file   "\x1b]0;title\a" (not a credential name)`) {
		t.Errorf("%q", lines)
	}
	for _, l := range lines {
		if len(l) > 200 || strings.ContainsFunc(l, func(r rune) bool { return r < ' ' || r > '~' }) {
			t.Errorf("%.80q", l)
		}
	}
}

// plantCredentialFile writes entries into the credential file as its owner
// can with the key, without the checks of the commands.
func plantCredentialFile(t *testing.T, f credential.FileSource, entries map[string]string) {
	t.Helper()
	key, err := os.ReadFile(f.IdentityPath)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := age.ParseIdentities(bytes.NewReader(key))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	var enc bytes.Buffer
	w, err := age.Encrypt(&enc, ids[0].(*age.X25519Identity).Recipient())
	if err != nil {
		t.Fatal(err)
	}
	_, err = w.Write(plain)
	if err := errors.Join(err, w.Close(), os.WriteFile(f.Path, enc.Bytes(), 0o600)); err != nil {
		t.Fatal(err)
	}
}

// TestShowRefsHasALimit: a list of names shows at most maxShownRefs of them
// and counts the rest; a list at the limit is shown whole.
func TestShowRefsHasALimit(t *testing.T) {
	for _, n := range []int{maxShownRefs - 1, maxShownRefs, maxShownRefs + 1, 5000} {
		refs := make([]string, n)
		for i := range refs {
			refs[i] = fmt.Sprintf("name_%d", i)
		}
		got := showRefs(refs)
		want, more := min(n, maxShownRefs), ""
		if n > maxShownRefs {
			more = fmt.Sprintf(", and %d more", n-maxShownRefs)
		}
		if strings.Count(got, "name_") != want || !strings.HasSuffix(got, fmt.Sprintf("name_%d%s", want-1, more)) {
			t.Errorf("%d names: %q", n, got)
		}
	}
}
