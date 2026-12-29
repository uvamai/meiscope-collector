//go:build msi

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/winservice"
)

// enrolFinish is the finish of the enrol command in the installed build: it
// flushes the identity, reports success, restarts the service and waits for it
// to be enrolled.
func enrolFinish() func(ctx context.Context, cfg platform.Config, saved *identity.Store, dir string, stdout, stderr io.Writer) error {
	return finishEnrol
}

// finishEnrol makes the saved identity take effect: it flushes it to the disk,
// reports success, restarts the installed service and waits until it runs and
// is enrolled.
func finishEnrol(ctx context.Context, cfg platform.Config, saved *identity.Store, dir string, stdout, stderr io.Writer) error {
	if err := saved.FlushIdentity(); err != nil {
		fmt.Fprintf(stderr, "warning: the identity could not be written out to the disk (%v); the enrolment worked and the code is used\n", err)
	}
	printEnrolled(stdout, saved, dir)
	svc, err := defaultEnrolService(cfg.HealthAddr)
	if err != nil {
		return enrolNotUp(err, filepath.Join(installDir(), logDir, logFile))
	}
	if err := restartAndWait(ctx, svc, saved.CollectorID(), clock.System{}); err != nil {
		return enrolNotUp(err, svc.logFile)
	}
	fmt.Fprintf(stdout, "the service %s is running and enrolled\n", winservice.Name)
	return nil
}

// defaultEnrolService returns the installed collector as a Windows service,
// wired to the real service manager and the real TCP table.
func defaultEnrolService(healthAddr string) (enrolService, error) {
	port, err := healthPort(healthAddr)
	if err != nil {
		return enrolService{}, err
	}
	c := controller{port: port}
	return enrolService{
		restart: c.restart,
		pid:     c.pid,
		portPID: c.portPID,
		status:  c.status,
		logFile: filepath.Join(installDir(), logDir, logFile),
	}, nil
}

// healthPort returns the port of the collector's health address.
func healthPort(addr string) (uint16, error) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, fmt.Errorf("MEISCOPE_HEALTH_ADDR %q: %w", addr, err)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("MEISCOPE_HEALTH_ADDR %q: no usable port", addr)
	}
	return uint16(n), nil //nolint:gosec // bounded above
}

// controller drives the installed service through the real service manager.
type controller struct{ port uint16 }

// restart stops the service when it runs and starts it again, returning only
// when Windows says that it runs.
func (c controller) restart(context.Context) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(winservice.Name)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	if q, err := s.Query(); err == nil && q.State != svc.Stopped {
		if _, err := s.Control(svc.Stop); err != nil {
			return err
		}
		for end := time.Now().Add(time.Minute); ; time.Sleep(50 * time.Millisecond) {
			if q, err := s.Query(); err != nil {
				return err
			} else if q.State == svc.Stopped {
				break
			} else if time.Now().After(end) {
				return errors.New("the service did not stop")
			}
		}
	}
	if err := s.Start(); err != nil {
		return err
	}
	for end := time.Now().Add(time.Minute); ; time.Sleep(50 * time.Millisecond) {
		if q, err := s.Query(); err != nil {
			return err
		} else if q.State == svc.Running {
			return nil
		} else if time.Now().After(end) {
			return errors.New("the service did not start")
		}
	}
}

// pid is the process id that the service manager names for the service.
func (c controller) pid() (uint32, error) {
	m, err := mgr.Connect()
	if err != nil {
		return 0, err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(winservice.Name)
	if err != nil {
		return 0, err
	}
	defer func() { _ = s.Close() }()
	q, err := s.Query()
	if err != nil {
		return 0, err
	}
	return q.ProcessId, nil
}

// portPID is the process id of the process that holds the collector's port.
func (c controller) portPID() (uint32, error) { return tcpPortOwner(c.port) }

// status reads the collector id that the running service reports.
func (c controller) status(ctx context.Context) (string, error) {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(c.port)))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/status", nil)
	if err != nil {
		return "", err
	}
	resp, err := statusClient.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("/status answered %d", resp.StatusCode)
	}
	var st struct {
		Enrolled    bool   `json:"enrolled"`
		CollectorID string `json:"collector_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return "", err
	}
	if !st.Enrolled {
		return "", errors.New("the service is not enrolled")
	}
	return st.CollectorID, nil
}

// statusClient calls nothing but the loopback of this machine and takes no
// proxy, whatever the machine or the settings say.
var statusClient = &http.Client{
	Timeout:   2 * time.Second,
	Transport: &http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return nil, nil }},
}

// iphlpapi is always loaded from the system's own directory.
var (
	iphlpapi            = syscall.NewLazyDLL("iphlpapi.dll")
	getExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")
)

// The table class and the address family of the extended TCP table whose rows
// name the owning process.
const (
	afInet              = 2
	tcpTableOwnerPIDAll = 5
	// A row is six uint32s: state, local address, local port, remote address,
	// remote port, owning process.
	tcpRowSize = 24
)

// tcpPortOwner returns the process id that holds the TCP port port. The
// standard library has no call for it: it asks Windows for the extended TCP
// table, which names the owning process of every local endpoint.
func tcpPortOwner(port uint16) (uint32, error) {
	var size uint32
	if r, _, _ := getExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet, tcpTableOwnerPIDAll, 0); windows.Errno(r) != windows.ERROR_INSUFFICIENT_BUFFER { //nolint:gosec // the call needs the address
		return 0, fmt.Errorf("GetExtendedTcpTable: %v", windows.Errno(r))
	}
	buf := make([]byte, size)
	if r, _, _ := getExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afInet, tcpTableOwnerPIDAll, 0); r != 0 { //nolint:gosec // as above
		return 0, fmt.Errorf("GetExtendedTcpTable: %v", windows.Errno(r))
	}
	n := *(*uint32)(unsafe.Pointer(&buf[0]))
	for i := uint32(0); i < n; i++ {
		off := 4 + i*tcpRowSize
		local := *(*uint32)(unsafe.Pointer(&buf[off+8])) // the local port, in network byte order
		if hostPort(uint16(local)) == port {
			return *(*uint32)(unsafe.Pointer(&buf[off+20])), nil // the owning process
		}
	}
	return 0, errors.New("no process holds the port")
}

// hostPort turns the port as the table gives it (network byte order) into the
// order of this machine.
func hostPort(v uint16) uint16 { return v<<8 | v>>8 }
