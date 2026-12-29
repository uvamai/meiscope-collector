//go:build msi

package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/settings"
	"github.com/uvamai/meiscope-collector/internal/winsec/winsectest"
	"github.com/uvamai/meiscope-collector/internal/winservice"
)

// msiCore is a fake core that accepts this build, and the settings to enrol with it.
// The CA file is one that only administrators can change, as the installed build wants.
func msiCore(t *testing.T, healthAddr string) (*enroltest.Core, func(string) string) {
	t.Helper()
	old := enroltest.Platform
	enroltest.Platform = enrol.Platform{OS: "windows", Arch: "amd64", Package: "msi", Version: platform.Version}
	t.Cleanup(func() { enroltest.Platform = old })
	core := enroltest.NewCore(t)
	pem, err := os.ReadFile(core.CAFile(t.TempDir()))
	must(t, err)
	ca := filepath.Join(winsectest.Dir(t), "core-ca.pem")
	winsectest.File(t, ca, winsectest.Admin, string(pem))
	env := map[string]string{"MEISCOPE_CORE_URL": core.URL, "MEISCOPE_CA_BUNDLE": ca, envCollectorName: enroltest.Name, "MEISCOPE_HEALTH_ADDR": healthAddr}
	return core, func(k string) string { return env[k] }
}

func enrolInstalled(getenv func(string) string) (stdout string, err error) {
	deps := defaultEnrolDeps()
	deps.stdin = strings.NewReader("mse1_restart_token\n")
	var out, errb bytes.Buffer
	err = enrolCmd(context.Background(), []string{"--token-file", "-"}, &out, &errb, getenv, deps)
	return out.String(), err
}

// TestEnrolRestartsTheServiceAndWaits: the installed build enrols against the fake
// core and restarts the service, which then reports the collector id, wherever the
// service listens.
func TestEnrolRestartsTheServiceAndWaits(t *testing.T) {
	addresses := []string{"", ":18090", "[::1]:18090"}
	if ip, ok := ownAddress(t); ok {
		addresses = append(addresses, netip.AddrPortFrom(ip, 18090).String())
	}
	for _, addr := range addresses {
		t.Run("at "+addr, func(t *testing.T) {
			i := install(t)
			i.prepare()
			if addr != "" {
				must(t, os.WriteFile(filepath.Join(i.outer, settings.File), []byte("MEISCOPE_HEALTH_ADDR="+addr+"\r\n"), 0o600))
			}
			must(t, i.Start())
			before := i.waitFor(svc.Running, 30*time.Second)
			i.wantEvents(winservice.Started, winservice.NotEnrolled)

			core, getenv := msiCore(t, addr)
			start := time.Now()
			out, err := enrolInstalled(getenv)
			if err != nil {
				t.Fatalf("enrol: %v\n%s", err, i.log())
			}
			t.Logf("enrolled after %v", time.Since(start).Round(time.Millisecond))
			if n := core.Requests("/collector/v1/enrol"); n != 1 {
				t.Errorf("%d enrol requests", n)
			}
			if !strings.Contains(out, enroltest.CollectorID) || !strings.Contains(out, "is running and enrolled") || strings.Contains(out, "mse1_") {
				t.Errorf("output %q", out)
			}
			if q := i.waitFor(svc.Running, time.Second); q.ProcessId == before.ProcessId {
				t.Error("the service was not restarted")
			}
			i.wantEvents(winservice.Stopped, winservice.Started)

			// The running service reports the same collector id on /status.
			at, err := healthTarget(valueOrDefault(addr))
			must(t, err)
			if id, err := readStatus(context.Background(), at); err != nil || id != enroltest.CollectorID {
				t.Errorf("/status says %q, %v", id, err)
			}

			if _, err := enrolInstalled(getenv); err == nil || !strings.Contains(err.Error(), "already enrolled") || !strings.Contains(err.Error(), "restart the service MeiscopeCollector") {
				t.Errorf("the second time: %v", err)
			}
			if n := core.Requests("/collector/v1/enrol"); n != 1 {
				t.Errorf("%d enrol requests after the second time", n)
			}
		})
	}
}

func valueOrDefault(addr string) string {
	if addr == "" {
		return platform.DefaultHealthAddr
	}
	return addr
}

// TestEnrolKeepsTheCodeWithoutAService: when the service is missing, disabled or not
// the one of the installer, no request reaches the core.
func TestEnrolKeepsTheCodeWithoutAService(t *testing.T) {
	core, getenv := msiCore(t, "")
	refused := func(name, want string) {
		t.Helper()
		out, err := enrolInstalled(getenv)
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "The enrolment code was not used") || out != "" {
			t.Errorf("%s: %v, output %q", name, err, out)
		}
		if n := core.Requests("/collector/v1/enrol"); n != 0 {
			t.Fatalf("%s: %d enrol requests", name, n)
		}
		if _, err := os.Lstat(filepath.Join(identity.DefaultDir(), "identity.json")); err == nil {
			t.Errorf("%s: there is an identity", name)
		}
	}
	refused("no service", "there is no service MeiscopeCollector")

	i := install(t)
	i.prepare()
	setStart := func(kind uint32) {
		t.Helper()
		c, err := i.Config()
		must(t, err)
		c.StartType = kind
		c.Password = ""
		must(t, i.UpdateConfig(c))
	}
	setStart(mgr.StartDisabled)
	refused("disabled", "is disabled")
	setStart(mgr.StartManual)
	i.account("LocalSystem")
	refused("another account", "LocalSystem")
	i.account(winservice.Account)

	// The allowed case beside them: the same machine, repaired.
	if _, err := enrolInstalled(getenv); err != nil || core.Requests("/collector/v1/enrol") != 1 {
		t.Errorf("repaired: %v, %d enrol requests", err, core.Requests("/collector/v1/enrol"))
	}
}

// TestEnrolSaysWhyTheServiceDidNotStart: the service refuses to start after the
// enrolment. The error has the reason at once, not after a minute, and says that the
// code is used.
func TestEnrolSaysWhyTheServiceDidNotStart(t *testing.T) {
	i := install(t)
	i.prepare()
	_, getenv := msiCore(t, "")
	deps := defaultEnrolDeps()
	deps.stdin = strings.NewReader("mse1_restart_token\n")
	finish := deps.finish
	deps.finish = func(ctx context.Context, cfg platform.Config, saved *identity.Store, dir string, stdout, stderr io.Writer) error {
		undo := loosen(t, filepath.Join(i.outer, logDir))
		defer undo()
		return finish(ctx, cfg, saved, dir, stdout, stderr)
	}
	must(t, i.SetRecoveryActionsOnNonCrashFailures(false))
	start := time.Now()
	err := enrolCmd(context.Background(), []string{"--token-file", "-"}, io.Discard, io.Discard, getenv, deps)
	if err == nil || !strings.Contains(err.Error(), winservice.BadLogFolder.Text) || !strings.Contains(err.Error(), enrolWorked) || strings.Contains(err.Error(), "..") {
		t.Errorf("enrol: %v", err)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("it took %v", took)
	}
}

// TestPortOwnerForReal: the table of this Windows names this process, for both
// families, and nobody for a port on which nobody listens.
func TestPortOwnerForReal(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:18091", "[::1]:18091", ":18091"} {
		l := listen(t, addr)
		at, err := healthTarget(addr)
		must(t, err)
		if pid, err := tcpPortOwner(at); err != nil || int(pid) != os.Getpid() {
			t.Errorf("%s: %d, %v, want %d", addr, pid, err, os.Getpid())
		}
		_ = l.Close()
		if pid, err := tcpPortOwner(at); err == nil {
			t.Errorf("%s: nobody listens, and it names %d", addr, pid)
		}
	}
}

func listen(t *testing.T, addr string) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", addr)
	must(t, err)
	return l
}
