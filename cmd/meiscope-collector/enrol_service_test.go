package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/statedir"
)

// fakeService is an enrolService for tests of restartAndWait.
type fakeService struct {
	restartErr error
	id         string
	statusErr  error
	pid        uint32
	pidErr     error
	port       uint32
	portErr    error
	statuses   int
}

func (f *fakeService) service() enrolService {
	return enrolService{
		restart: func(context.Context) error { return f.restartErr },
		pid:     func() (uint32, error) { return f.pid, f.pidErr },
		portPID: func() (uint32, error) { return f.port, f.portErr },
		status: func(context.Context) (string, error) {
			f.statuses++
			return f.id, f.statusErr
		},
		logFile: `C:\ProgramData\Meiscope Collector\logs\collector.log`,
	}
}

// TestRestartAndWaitEnrolled: a service that reports the right collector id
// and holds its own port is accepted.
func TestRestartAndWaitEnrolled(t *testing.T) {
	f := (&fakeService{id: "collector-1", pid: 42, port: 42}).service()
	if err := restartAndWait(context.Background(), f, "collector-1", clock.NewFake(time.Now())); err != nil {
		t.Fatalf("restartAndWait: %v", err)
	}
}

// TestRestartAndWaitComparesTheProcessAtThePort: a stale process at the port
// is never reported as success.
func TestRestartAndWaitComparesTheProcessAtThePort(t *testing.T) {
	f := (&fakeService{id: "collector-1", pid: 42, port: 99}).service()
	err := restartAndWait(context.Background(), f, "collector-1", clock.NewFake(time.Now()))
	if err == nil || !strings.Contains(err.Error(), "the process at the port is 99, the service 42") {
		t.Fatalf("restartAndWait: %v", err)
	}
}

// TestRestartAndWaitComparesTheCollectorID: a service that reports another
// collector is never reported as success.
func TestRestartAndWaitComparesTheCollectorID(t *testing.T) {
	f := (&fakeService{id: "other", pid: 42, port: 42}).service()
	err := restartAndWait(context.Background(), f, "collector-1", clock.NewFake(time.Now()))
	if err == nil || !strings.Contains(err.Error(), "collector other, not collector-1") {
		t.Fatalf("restartAndWait: %v", err)
	}
}

// TestRestartAndWaitRefusesAFailedRestart: when the service does not restart,
// the command never reports success.
func TestRestartAndWaitRefusesAFailedRestart(t *testing.T) {
	f := (&fakeService{restartErr: errors.New("no such service")}).service()
	err := restartAndWait(context.Background(), f, "collector-1", clock.NewFake(time.Now()))
	if err == nil || !strings.Contains(err.Error(), "could not be restarted") {
		t.Fatalf("restartAndWait: %v", err)
	}
}

// TestRestartAndWaitNeedsBothProcesses: a process that cannot be named is never taken
// for the right one.
func TestRestartAndWaitNeedsBothProcesses(t *testing.T) {
	for want, f := range map[string]*fakeService{
		"the process that holds the port could not be read: no table":  {id: "collector-1", pid: 42, port: 42, portErr: errors.New("no table")},
		"the service manager does not name a process: no such service": {id: "collector-1", pid: 42, port: 42, pidErr: errors.New("no such service")},
		"the service does not answer":                                  {id: "collector-1", pid: 42, port: 42, statusErr: errors.New("the service does not answer")},
	} {
		err := restartAndWait(context.Background(), f.service(), "collector-1", clock.NewFake(time.Now()))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v, want %q", err, want)
		}
	}
}

// TestRestartAndWaitStopsAfterTheLimit: a service that never comes up is waited for
// one minute, no less and not much more.
func TestRestartAndWaitStopsAfterTheLimit(t *testing.T) {
	start := time.Now()
	clk := clock.NewFake(start)
	f := (&fakeService{id: "collector-1", pid: 42, port: 99}).service()
	err := restartAndWait(context.Background(), f, "collector-1", clk)
	if err == nil {
		t.Fatal("restartAndWait reported success although the port is held by another process")
	}
	if waited := clk.Now().Sub(start); waited < 60*time.Second || waited > 62*time.Second {
		t.Errorf("stopped after %v, want one minute", waited)
	}
}

// TestEnrolNotUpSaysTheCodeIsUsed: the error of a service that did not come up says
// that the enrolment worked and the code is used. It sends the reader to the log only
// when the service ran, and has one full stop between its sentences.
func TestEnrolNotUpSaysTheCodeIsUsed(t *testing.T) {
	const log = `C:\ProgramData\Meiscope Collector\logs\collector.log`
	const used = "reason. The enrolment itself worked and the code is used: do not ask for a second code. "
	for _, reason := range []string{"the reason", "The reason."} {
		ran := enrolNotUp(fmt.Errorf("it: %w", errors.New(reason)), log).Error()
		if !strings.Contains(ran, used) || !strings.Contains(ran, log) || strings.Contains(ran, "..") {
			t.Errorf("a service that ran: %s", ran)
		}
		not := enrolNotUp(fmt.Errorf("it: %w", didNotRun{errors.New(reason)}), log).Error()
		if !strings.Contains(not, used) || strings.Contains(not, log) || !strings.Contains(not, "did not run") || strings.Contains(not, "..") {
			t.Errorf("a service that did not run: %s", not)
		}
	}
}

// TestEnrolReturnsTheErrorOfTheFinish: a restart that failed is an error of the command.
func TestEnrolReturnsTheErrorOfTheFinish(t *testing.T) {
	core := enroltest.NewCore(t)
	deps := testEnrolDeps("mse1_finish_error\n")
	failed := errors.New("synthetic failure")
	deps.finish = func(context.Context, platform.Config, *identity.Store, string, io.Writer, io.Writer) error {
		return failed
	}
	err := enrolCmd(context.Background(), []string{"--token-file", "-"}, io.Discard, io.Discard, enrolEnv(core, t.TempDir()), deps)
	if !errors.Is(err, failed) {
		t.Errorf("enrol: %v", err)
	}
}

// noReader fails the test when somebody asks for the code.
type noReader struct{ t *testing.T }

func (r noReader) Read([]byte) (int, error) {
	r.t.Error("the code was asked for")
	return 0, io.EOF
}

// TestEnrolAsksForTheCodeLast: when the service is not ready, a setting is wrong or
// the collector is enrolled already, the code is neither asked for nor sent.
func TestEnrolAsksForTheCodeLast(t *testing.T) {
	core := enroltest.NewCore(t)
	good := enrolEnv(core, t.TempDir())
	enrolled := enrolEnv(core, t.TempDir())
	if err := enrolCmd(context.Background(), []string{"--token-file", "-"}, io.Discard, io.Discard, enrolled, testEnrolDeps("mse1_first\n")); err != nil {
		t.Fatal(err)
	}
	with := func(name, value string) func(string) string {
		return func(k string) string {
			if k == name {
				return value
			}
			return good(k)
		}
	}
	before := core.Requests("/collector/v1/enrol")
	for _, c := range []struct {
		name   string
		getenv func(string) string
		ready  error
		want   string
	}{
		{"no service", good, errors.New("There is no such service."), "There is no such service. The enrolment code was not used"}, //nolint:revive,staticcheck // error-strings: as Windows says it
		{"no name", with(envCollectorName, ""), nil, "the collector name is required"},
		{"no core", with("MEISCOPE_CORE_URL", ""), nil, "MEISCOPE_CORE_URL is not set"},
		{"a bad setting", with(envScopeRefresh, "never"), nil, envScopeRefresh},
		{"no fixed port", with("MEISCOPE_HEALTH_ADDR", "127.0.0.1:0"), nil, "MEISCOPE_HEALTH_ADDR"},
		{"already enrolled", enrolled, nil, "already enrolled"},
	} {
		deps := testEnrolDeps("")
		deps.stdin = noReader{t}
		deps.ready = func() error { return c.ready }
		deps.finish = func(context.Context, platform.Config, *identity.Store, string, io.Writer, io.Writer) error {
			t.Errorf("%s: it went on to the end", c.name)
			return nil
		}
		err := enrolCmd(context.Background(), []string{"--token-file", "-"}, io.Discard, io.Discard, c.getenv, deps)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	if n := core.Requests("/collector/v1/enrol") - before; n != 0 {
		t.Errorf("%d requests to the core", n)
	}
}

// TestTheTokenFileGoesWhenTheLockStays: the code is used, so its file is wiped even
// when the lock could not be given back, and the error says that the code is used.
func TestTheTokenFileGoesWhenTheLockStays(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("mse1_lock_stays\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tf, err := openTokenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	stuck := errors.New("synthetic failure")
	err = afterSave(func() error { return stuck }, tf, io.Discard)
	_ = tf.Close()
	if !errors.Is(err, stuck) || !strings.Contains(err.Error(), "the code is used") {
		t.Errorf("afterSave: %v", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the token file is still there: %v", err)
	}
}

// TestHealthTarget: the service is asked where it listens; only an address that
// stands for every address is asked at the loopback.
func TestHealthTarget(t *testing.T) {
	for addr, want := range map[string]string{
		"127.0.0.1:8090": "127.0.0.1:8090", "10.20.0.31:18090": "10.20.0.31:18090", "[::1]:18090": "[::1]:18090", "[fd00::5]:1": "[fd00::5]:1",
		":18090": "127.0.0.1:18090", "0.0.0.0:18090": "127.0.0.1:18090", "[::]:18090": "127.0.0.1:18090", "localhost:80": "127.0.0.1:80",
	} {
		if got, err := healthTarget(addr); err != nil || got.String() != want {
			t.Errorf("%s: %s, %v, want %s", addr, got, err, want)
		}
	}
	for _, addr := range []string{"", "127.0.0.1", ":0", "127.0.0.1:99999"} {
		if got, err := healthTarget(addr); err == nil || !strings.Contains(err.Error(), "MEISCOPE_HEALTH_ADDR") {
			t.Errorf("%q: %s, %v", addr, got, err)
		}
	}
}

// TestReadStatus: what the service answers is told apart, and nothing else counts as
// enrolled.
func TestReadStatus(t *testing.T) {
	answer := http.NotFoundHandler()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answer.ServeHTTP(w, r) }))
	at := netip.MustParseAddrPort(srv.Listener.Addr().String())
	text := func(s string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, s) })
	}
	for _, c := range []struct {
		answer   http.Handler
		id, want string
	}{
		{text(`{"enrolled":true,"collector_id":"collector-1"}`), "collector-1", ""},
		{text(`{"enrolled":false,"collector_id":"collector-1"}`), "", "says that it is not enrolled"},
		{http.NotFoundHandler(), "", "says that it is not enrolled"},
		{text(`no JSON`), "", "cannot be read"},
		{http.RedirectHandler("http://192.0.2.1/", http.StatusTeapot), "", "HTTP 418"},
	} {
		answer = c.answer
		id, err := readStatus(context.Background(), at)
		if id != c.id || (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q, %v, want %q, %q", id, err, c.id, c.want)
		}
	}
	srv.Close()
	if _, err := readStatus(context.Background(), at); err == nil || !strings.Contains(err.Error(), "does not answer") {
		t.Errorf("nobody there: %v", err)
	}
}

// ownAddress is an address of this machine that is not a loopback one, or none.
func ownAddress(t *testing.T) (netip.Addr, bool) {
	t.Helper()
	all, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range all {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsGlobalUnicast() {
			ip, _ := netip.AddrFromSlice(n.IP.To4())
			return ip, true
		}
	}
	return netip.Addr{}, false
}

// TestStatusAtAnotherAddressOfThisMachine: a collector that listens on an address of
// the network answers /status to a program of the same machine, and to no other one.
func TestStatusAtAnotherAddressOfThisMachine(t *testing.T) {
	guard := listenerGuard(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"enrolled":true,"collector_id":"collector-1"}`)
	}), false)
	for _, c := range []struct {
		name, peer, called, host, path string
		want                           int
	}{
		{"the same address", "192.0.2.7:50000", "192.0.2.7:8090", "localhost:8090", "/status", http.StatusOK},
		{"another machine", "192.0.2.8:50000", "192.0.2.7:8090", "localhost:8090", "/status", http.StatusForbidden},
		{"a name of the network", "192.0.2.7:50000", "192.0.2.7:8090", "collector.example:8090", "/status", http.StatusForbidden},
		{"a command", "192.0.2.7:50000", "192.0.2.7:8090", "localhost:8090", "/pause", http.StatusForbidden},
		{"the loopback", "127.0.0.1:50000", "127.0.0.1:8090", "localhost:8090", "/status", http.StatusOK},
	} {
		called := net.TCPAddrFromAddrPort(netip.MustParseAddrPort(c.called))
		r := httptest.NewRequest(http.MethodGet, c.path, nil)
		r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, net.Addr(called)))
		r.RemoteAddr, r.Host = c.peer, c.host
		w := httptest.NewRecorder()
		guard.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s: %d, want %d", c.name, w.Code, c.want)
		}
	}

	ip, ok := ownAddress(t)
	if !ok {
		t.Log("this machine has no address but the loopback: not tried for real")
		return
	}
	ln, err := net.Listen("tcp", netip.AddrPortFrom(ip, 0).String())
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: guard, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()
	if id, err := readStatus(context.Background(), netip.MustParseAddrPort(ln.Addr().String())); err != nil || id != "collector-1" {
		t.Errorf("for real, at %s: %q, %v", ln.Addr(), id, err)
	}
}

// TestPortOwner: the process is the one that answers at this address, not just one
// with the same port.
func TestPortOwner(t *testing.T) {
	table := func(rows ...any) (all []listener) {
		for i := 0; i < len(rows); i += 2 {
			all = append(all, listener{netip.MustParseAddrPort(rows[i].(string)), uint32(rows[i+1].(int))}) //nolint:gosec // small
		}
		return all
	}
	for _, c := range []struct {
		name, at string
		all      []listener
		want     uint32
	}{
		{"alone", "127.0.0.1:8090", table("127.0.0.1:80", 1, "127.0.0.1:8090", 2), 2},
		{"another one at another address first", "127.0.0.1:8090", table("192.0.2.1:8090", 1, "127.0.0.1:8090", 2), 2},
		{"the exact address before every address", "127.0.0.1:8090", table("0.0.0.0:8090", 1, "127.0.0.1:8090", 2), 2},
		{"every address", "192.0.2.1:8090", table("127.0.0.1:8090", 1, "0.0.0.0:8090", 2), 2},
		{"both families", "127.0.0.1:8090", table("[::1]:8090", 1, "[::]:8090", 2), 2},
		{"IPv6", "[::1]:8090", table("0.0.0.0:8090", 1, "[::1]:8090", 2), 2},
		{"IPv6 with a zone", "[fe80::1%4]:8090", table("[fe80::1]:8090", 2), 2},
		{"only another address", "127.0.0.1:8090", table("192.0.2.1:8090", 1), 0},
		{"only another family", "[::1]:8090", table("0.0.0.0:8090", 1), 0},
	} {
		got, err := portOwner(c.all, netip.MustParseAddrPort(c.at))
		if got != c.want || (err == nil) != (c.want != 0) {
			t.Errorf("%s: %d, %v, want %d", c.name, got, err, c.want)
		}
	}
}

// TestParseListeners: the two tables as Windows lays them out.
func TestParseListeners(t *testing.T) {
	v4 := append([]byte{2, 0, 0, 0}, 2, 0, 0, 0, 127, 0, 0, 1, 0x1f, 0x9a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 3, 2, 1)
	v4 = append(v4, 2, 0, 0, 0, 0, 0, 0, 0, 0, 80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0)
	v4 = append(v4, 0xff, 0xff) // the call gives more room than it fills
	got, err := parseListeners(v4, false)
	want := []listener{{netip.MustParseAddrPort("127.0.0.1:8090"), 0x01020304}, {netip.MustParseAddrPort("0.0.0.0:80"), 9}}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("IPv4: %v, %v", got, err)
	}
	v6 := make([]byte, 4+56)
	v6[0], v6[4+15], v6[4+20], v6[4+21], v6[4+52] = 1, 1, 0x1f, 0x9a, 7
	got, err = parseListeners(v6, true)
	if want := []listener{{netip.MustParseAddrPort("[::1]:8090"), 7}}; err != nil || !slices.Equal(got, want) {
		t.Errorf("IPv6: %v, %v", got, err)
	}
	for _, short := range [][]byte{nil, {1}, {1, 0, 0, 0}, v4[:40], {0xff, 0xff, 0xff, 0xff, 0}} {
		if got, err := parseListeners(short, false); err == nil {
			t.Errorf("%v was read as %v", short, got)
		}
	}
}

// takeIdentityLock takes the identity lock of dir for a moment. It fails with
// statedir.ErrLocked while another process holds it.
func takeIdentityLock(dir string) error {
	d, err := statedir.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	l, err := d.Lock(context.Background(), identity.LockFile, statedir.Exclusive, 0)
	if err != nil {
		return err
	}
	return l.Unlock()
}

// TestEnrolRestartComesAfterTheLockIsFree: the finish, which restarts the
// service, runs only after the identity lock is free again.
func TestEnrolRestartComesAfterTheLockIsFree(t *testing.T) {
	core := enroltest.NewCore(t)
	dir := t.TempDir()
	getenv := enrolEnv(core, dir)
	deps := testEnrolDeps("mse1_restart_lock\n")
	deps.finish = func(context.Context, platform.Config, *identity.Store, string, io.Writer, io.Writer) error {
		if err := takeIdentityLock(getenv(envStateDir)); err != nil {
			t.Errorf("the identity lock is not free before the restart: %v", err)
		}
		return nil
	}
	var out, errb bytes.Buffer
	if err := enrolCmd(context.Background(), []string{"--token-file", "-"}, &out, &errb, getenv, deps); err != nil {
		t.Fatalf("enrol: %v (%s)", err, errb.String())
	}
}
