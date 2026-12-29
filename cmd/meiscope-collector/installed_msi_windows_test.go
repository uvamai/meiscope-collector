//go:build msi

package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/uvamai/meiscope-collector/internal/egress"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/settings"
	"github.com/uvamai/meiscope-collector/internal/testpki"
	"github.com/uvamai/meiscope-collector/internal/winsec"
	"github.com/uvamai/meiscope-collector/internal/winsec/winsectest"
)

// callCounter is a listener that counts who calls it.
type callCounter struct {
	addr  string
	calls atomic.Int32
}

func newCallCounter(t *testing.T) *callCounter {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	c := &callCounter{addr: l.Addr().String()}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			c.calls.Add(1)
			_ = conn.Close()
		}
	}()
	return c
}

// TestInstalledProgramAtItsPlace uses the real folder and the real environment.
func TestInstalledProgramAtItsPlace(t *testing.T) {
	state := identity.DefaultDir()
	outer := filepath.Dir(state)
	if _, err := os.Lstat(outer); err == nil {
		t.Fatalf("%s is there: this test needs a machine without a collector", outer)
	}
	t.Cleanup(func() { _ = os.RemoveAll(outer) }) // it was not there before
	if err := errors.Join(winsec.MakeDir(outer, winsec.ServiceReads), winsec.MakeDir(state, winsec.ServiceWrites)); err != nil {
		t.Fatal(err)
	}
	own, machine, service := newCallCounter(t), newCallCounter(t), newCallCounter(t)
	elsewhere := filepath.Join(t.TempDir(), "elsewhere")
	for name, value := range map[string]string{
		"ProgramData": elsewhere, envStateDir: elsewhere, "HTTPS_PROXY": "http://" + machine.addr,
		"MEISCOPE_PROXY_URL": "http://" + machine.addr, "MEISCOPE_CT_DOMAINS": "environment.example",
	} {
		t.Setenv(name, value)
	}
	const rights = "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;" + winsec.ServiceSID + ")"
	const base = "MEISCOPE_CT_DOMAINS=file.example\nMEISCOPE_CT_CRTSH_FALLBACK=false\nMEISCOPE_CT_CERTSPOTTER_URL=https://"
	for name, c := range map[string]struct {
		service, more  string
		called, unused *callCounter
	}{
		"a proxy in the file":    {service.addr, "MEISCOPE_PROXY_URL=http://" + own.addr + "\n", own, service},
		"no proxy in the file":   {service.addr, "", service, own},
		"a refused path":         {service.addr, envStateDir + "='" + state + "'\n", nil, nil},
		"the proxy of a machine": {service.addr, "HTTPS_PROXY=http://" + machine.addr + "\n", nil, nil},
		// Go never takes the proxy of the machine to this machine itself.
		"a service elsewhere": {"service.invalid", "", nil, nil},
	} {
		file := filepath.Join(outer, settings.File)
		_ = os.Remove(file)
		winsectest.File(t, file, rights, base+c.service+"\n"+c.more)
		for _, n := range []*callCounter{own, machine, service} {
			n.calls.Store(0)
		}
		var out, errb bytes.Buffer
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		code := run(ctx, []string{"ct-poll"}, &out, &errb, os.Getenv)
		cancel()
		text := errb.String()
		if machine.calls.Load() != 0 {
			t.Errorf("%s: the proxy of the machine was called", name)
		}
		if c.service != service.addr {
			if own.calls.Load()+service.calls.Load() != 0 || !strings.Contains(text, "service.invalid") {
				t.Errorf("%s: %s", name, text)
			}
			continue
		}
		if c.called == nil {
			if code != 1 || own.calls.Load()+service.calls.Load() != 0 || !strings.Contains(text, file) {
				t.Errorf("%s: exit %d: %s", name, code, text)
			}
			continue
		}
		if c.called.calls.Load() == 0 || c.unused.calls.Load() != 0 {
			t.Errorf("%s: the wrong way out: %s", name, text)
		}
		for _, want := range []string{"MEISCOPE_CT_DOMAINS, MEISCOPE_PROXY_URL; write", "not used: HTTPS_PROXY; ", "not used: MEISCOPE_STATE_DIR; "} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: no warning %q: %s", name, want, text)
			}
		}
		if strings.Contains(text, "environment.example") {
			t.Errorf("%s: a value of the environment: %s", name, text)
		}
	}
	if _, err := os.Lstat(elsewhere); err == nil {
		t.Error("the directory of the environment was made")
	}
}

// TestInstalledProgram is about the program that the installer puts on a machine
// where nothing is installed yet.
func TestInstalledProgram(t *testing.T) {
	outer := filepath.Dir(identity.DefaultDir())
	if _, err := os.Lstat(outer); err == nil {
		t.Fatalf("%s is there: this test needs a machine without a collector", outer)
	}
	if p := buildPlatform(); p.OS != "windows" || p.Package != "msi" || !canEnrol(p) {
		t.Errorf("it calls itself %+v", p)
	}
	if !defaultEnrolDeps().refuseTokenArg {
		t.Error("it takes the code from the command line")
	}
	state := filepath.Join(t.TempDir(), "state")
	process := envOf(map[string]string{envStateDir: state, envScopeFile: filepath.Join(state, "scope.json")})
	for _, args := range [][]string{{"run"}, {"enrol", "--token-file", "-"}, {"ct-poll"}, {"credential", "init"}, {"privacy", "disable", "--yes"}, {"adapter", "list"}} {
		var out, errb bytes.Buffer
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second) // "run" would go on
		code := run(ctx, args, &out, &errb, process)
		cancel()
		if code != 1 || !strings.Contains(errb.String(), "not installed on this machine") || !strings.Contains(errb.String(), outer) {
			t.Errorf("%v: exit %d: %s", args, code, errb.String())
		}
	}
	for _, dir := range []string{outer, state} {
		if _, err := os.Lstat(dir); err == nil {
			t.Errorf("%s was made", dir)
		}
	}
	r, _ := http.NewRequest(http.MethodGet, "https://core.example", http.NoBody) //nolint:noctx // not sent
	if u, err := http.DefaultTransport.(*http.Transport).Proxy(r); err == nil {
		t.Errorf("Go's default transport works, with the proxy %v", u)
	}
	var out, errb bytes.Buffer
	if code := run(context.Background(), []string{"version"}, &out, &errb, process); code != 0 {
		t.Errorf("version: exit %d: %s", code, errb.String())
	}
}

// TestInstalledProgramBundle: what a person owns could be the file of the service
// when the service reads it, and enrol accepts nothing else than the service.
func TestInstalledProgramBundle(t *testing.T) {
	who, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	pem := testpki.PEM(testpki.NewRoot(t, "bundle CA", time.Now()).Cert)
	dir := winsectest.Dir(t)
	const rights = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;WD)"
	for owner, ok := range map[string]bool{"BA": true, who.User.Sid.String(): false} {
		path := filepath.Join(dir, "bundle-"+owner+".pem")
		winsectest.File(t, path, "O:"+owner+rights, pem)
		_, err := egress.Transport(egress.LoadConfig(envOf(map[string]string{"MEISCOPE_CA_BUNDLE": path})), nil, egress.Options{PinnedOnly: true})
		if (err == nil) != ok || err != nil && !strings.Contains(err.Error(), "/setowner") {
			t.Errorf("owner %s: %v", owner, err)
		}
	}
	// The command that sets the owner is not for a file of another machine.
	if _, err := egress.Transport(egress.LoadConfig(envOf(map[string]string{"MEISCOPE_CA_BUNDLE": `\\server.invalid\share\ca.pem`})), nil, egress.Options{PinnedOnly: true}); err == nil || strings.Contains(err.Error(), "icacls") {
		t.Errorf("a share: %v", err)
	}
}
