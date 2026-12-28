package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/egress"
	"github.com/uvamai/meiscope-collector/internal/platform"
)

// ctProxy is a proxy that answers for the CT services itself, whose names do
// not resolve, and refuses every tunnel.
type ctProxy struct {
	*httptest.Server
	mu    sync.Mutex
	seen  []string // hosts of the requests, "CONNECT host:port" for tunnels
	login []string // Proxy-Authorization of the tunnels
}

func newCTProxy(t *testing.T) *ctProxy {
	t.Helper()
	certspotter, crtsh := fakeCTServices(t)
	p := &ctProxy{}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		if r.Method == http.MethodConnect {
			p.seen = append(p.seen, "CONNECT "+r.Host)
			p.login = append(p.login, r.Header.Get("Proxy-Authorization"))
			w.WriteHeader(http.StatusForbidden)
			return
		}
		p.seen = append(p.seen, r.Host)
		service := map[string]*httptest.Server{"certspotter.invalid": certspotter, "crtsh.invalid": crtsh}[r.Host]
		if service == nil {
			http.NotFound(w, r)
			return
		}
		service.Config.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(p.Close)
	return p
}

func (p *ctProxy) hosts() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	seen := slices.Clone(p.seen)
	slices.Sort(seen)
	return slices.Compact(seen)
}

// ctCommands runs one poll in each way there is, and returns its error. A source
// that fails is an error of ct-baseline only; the others write it to the log.
var ctCommands = map[string]func(t *testing.T, env map[string]string, creds credentialSource, log io.Writer) error{
	"ct-poll": func(_ *testing.T, env map[string]string, creds credentialSource, log io.Writer) error {
		env["MEISCOPE_CT_DOMAINS"] = "owned.example"
		deps := testDeps(nil)
		deps.creds = creds
		return ctPollCmd(context.Background(), nil, io.Discard, log, envOf(env), deps)
	},
	"ct-baseline": func(_ *testing.T, env map[string]string, creds credentialSource, log io.Writer) error {
		deps := testDeps(nil)
		deps.creds = creds
		return ctBaselineCmd(context.Background(), []string{"--domain", "owned.example"}, io.Discard, log, envOf(env), deps)
	},
	"run": func(t *testing.T, env map[string]string, creds credentialSource, log io.Writer) error {
		f := newEnrolledFixture(t, clock.NewFake(time.Now().Truncate(time.Second)), 0)
		f.core.Submit.SetDomains("owned.example")
		for k, v := range env {
			f.env[k] = v
		}
		f.env[envCTInterval] = "1h"
		deps := f.deps() // the core has a transport of its own here
		deps.creds = creds
		rt, err := newEnrolledRuntime(f.getenv, platform.Config{}, slog.New(slog.NewTextHandler(log, nil)), deps)
		if err != nil {
			return err
		}
		rt.loadMode(context.Background())
		return rt.pollCT(context.Background())
	},
}

func noCreds(func(string) string) (credential.Source, error) { return credential.None{}, nil }

func TestCTGoesThroughTheProxy(t *testing.T) {
	for name, poll := range ctCommands {
		t.Run(name, func(t *testing.T) {
			p := newCTProxy(t)
			err := poll(t, map[string]string{
				"MEISCOPE_PROXY_URL":          p.URL,
				"MEISCOPE_CT_CERTSPOTTER_URL": "http://certspotter.invalid",
				"MEISCOPE_CT_CRTSH_URL":       "http://crtsh.invalid",
				// Roots for a file that only administrators read must not end the poll.
				"MEISCOPE_CA_BUNDLE": t.TempDir() + "/not-there.pem",
			}, noCreds, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			want := []string{"certspotter.invalid"}
			if name == "ct-baseline" {
				want = append(want, "crtsh.invalid")
			}
			if got := p.hosts(); !slices.Equal(got, want) {
				t.Fatalf("the proxy saw %q, want %q", got, want)
			}
		})
	}
}

// The logs and crt.sh as the fallback are asked through the proxy too.
func TestCTSourcesGoThroughTheProxy(t *testing.T) {
	p := newCTProxy(t)
	_ = ctCommands["ct-poll"](t, map[string]string{
		"MEISCOPE_PROXY_URL":          p.URL,
		"MEISCOPE_CT_CERTSPOTTER_URL": "http://broken.invalid",
		"MEISCOPE_CT_CRTSH_URL":       "http://crtsh.invalid",
		"MEISCOPE_CT_LOGS":            "static=https://static.invalid/,rfc6962=https://rfc.invalid/",
	}, noCreds, io.Discard)
	want := []string{"CONNECT rfc.invalid:443", "CONNECT static.invalid:443", "broken.invalid", "crtsh.invalid"}
	if got := p.hosts(); !slices.Equal(got, want) {
		t.Fatalf("the proxy saw %q, want %q", got, want)
	}
}

func TestCTProxyBypass(t *testing.T) {
	for name, poll := range ctCommands {
		t.Run(name, func(t *testing.T) {
			p := newCTProxy(t)
			certspotter, crtsh := fakeCTServices(t)
			err := poll(t, map[string]string{
				"MEISCOPE_PROXY_URL": p.URL, "MEISCOPE_NO_PROXY": "127.0.0.1",
				"MEISCOPE_CT_CERTSPOTTER_URL": certspotter.URL, "MEISCOPE_CT_CRTSH_URL": crtsh.URL,
			}, noCreds, io.Discard)
			if err != nil || len(p.hosts()) != 0 {
				t.Fatalf("the proxy saw %q, %v", p.hosts(), err)
			}
		})
	}
}

func TestCTSignsInAtTheProxy(t *testing.T) {
	const password = "synthetic-proxy-password"
	for name, poll := range ctCommands {
		t.Run(name, func(t *testing.T) {
			p := newCTProxy(t)
			var log bytes.Buffer
			err := poll(t, map[string]string{
				"MEISCOPE_PROXY_URL": p.URL, "MEISCOPE_PROXY_CREDENTIAL": "proxy",
				"MEISCOPE_CT_CERTSPOTTER_URL": "https://certspotter.invalid", "MEISCOPE_CT_CRTSH_FALLBACK": "false",
			}, func(func(string) string) (credential.Source, error) {
				return staticCreds{"proxy": "collector:" + password}, nil
			}, &log)
			if err != nil {
				log.WriteString(err.Error())
			}
			if !strings.Contains(log.String(), "Forbidden") || strings.Contains(log.String(), password) {
				t.Fatalf("a refused tunnel: %s", log.String())
			}
			if got := p.hosts(); !slices.Equal(got, []string{"CONNECT certspotter.invalid:443"}) {
				t.Fatalf("the proxy saw %q", got)
			}
			want := "Basic " + base64.StdEncoding.EncodeToString([]byte("collector:"+password))
			if p.login[0] != want {
				t.Fatal("the tunnel has no sign-in, or another one")
			}
		})
	}
}

// A wrong proxy setting is an error. The services are never asked without it.
func TestCTRefusesABadProxy(t *testing.T) {
	for name, poll := range ctCommands {
		t.Run(name, func(t *testing.T) {
			certspotter, crtsh := fakeCTServices(t)
			err := poll(t, map[string]string{ //nolint:gosec // not a real login
				"MEISCOPE_PROXY_URL":          "http://user:synthetic@proxy.invalid:3128",
				"MEISCOPE_CT_CERTSPOTTER_URL": certspotter.URL, "MEISCOPE_CT_CRTSH_URL": crtsh.URL,
			}, noCreds, io.Discard)
			if err == nil || !strings.Contains(err.Error(), egress.ErrProxyUserinfo.Error()) || strings.Contains(err.Error(), "synthetic") {
				t.Fatalf("got %v", err)
			}
		})
	}
}

// Without a setting of the collector HTTPS_PROXY counts, as before. Go reads it
// once in a process, so another one asks.
func TestCTKeepsTheProxyOfTheEnvironment(t *testing.T) {
	if os.Getenv("CT_PROXY_CHILD") != "" {
		_ = ctCommands["ct-poll"](t, map[string]string{
			"MEISCOPE_CT_CERTSPOTTER_URL": "https://certspotter.invalid", "MEISCOPE_CT_CRTSH_FALLBACK": "false",
		}, noCreds, io.Discard)
		return
	}
	p := newCTProxy(t)
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1") //nolint:gosec // the test program itself
	cmd.Env = append(os.Environ(), "CT_PROXY_CHILD=1", "HTTPS_PROXY="+p.URL, "NO_PROXY=", "https_proxy="+p.URL, "no_proxy=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := p.hosts(); !slices.Equal(got, []string{"CONNECT certspotter.invalid:443"}) {
		t.Fatalf("the proxy saw %q", got)
	}
}
