//go:build msi

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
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

// enrolReady is what the enrol command of the installed build checks before it asks
// for the code: the service with which the enrolment takes effect.
func enrolReady() func() error { return serviceReady }

// serviceReady says why this user could not restart the installed service with a new
// identity, or nil. It changes nothing.
func serviceReady() error {
	return withService(func(s *mgr.Service) error {
		c, err := s.Config()
		if err != nil {
			return err
		}
		if err := (winservice.Installed{Type: c.ServiceType, Account: c.ServiceStartName}).CheckAccount(); err != nil {
			return fmt.Errorf("%w. Repair the installation", err)
		}
		if c.StartType == mgr.StartDisabled {
			return fmt.Errorf("the service %s is disabled, so Windows would not start it: set its start type to automatic first", winservice.Name)
		}
		return nil
	})
}

// withService runs do with the installed service, open with every right. The error is
// a didNotRun when the service could not be opened.
func withService(do func(s *mgr.Service) error) error {
	m, err := mgr.Connect()
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return didNotRun{notElevated(err)}
	}
	if err != nil {
		return didNotRun{fmt.Errorf("the service manager of Windows: %w", err)}
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(winservice.Name)
	switch {
	case errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST):
		return didNotRun{fmt.Errorf("%w: the installer makes it. Repair the installation", errNoService)}
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return didNotRun{notElevated(err)}
	case err != nil:
		return didNotRun{fmt.Errorf("the service %s: %w", winservice.Name, err)}
	}
	defer func() { _ = s.Close() }()
	return do(s)
}

var errNoService = errors.New("there is no service " + winservice.Name)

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
	log := filepath.Join(installDir(), logDir, logFile)
	at, err := healthTarget(cfg.HealthAddr)
	if err != nil {
		return enrolNotUp(didNotRun{err}, log)
	}
	if err := restartAndWait(ctx, installedAsService(at, log), saved.CollectorID(), clock.System{}); err != nil {
		return enrolNotUp(err, log)
	}
	fmt.Fprintf(stdout, "the service %s is running and enrolled\n", winservice.Name)
	return nil
}

// installedAsService is the installed collector as a Windows service, wired to the
// real service manager and the real TCP table. It answers at the address at.
func installedAsService(at netip.AddrPort, log string) enrolService {
	return enrolService{
		restart: func(context.Context) error {
			if err := withService(stopInstalled); err != nil {
				return didNotRun{err}
			}
			return withService(startInstalled)
		},
		pid: func() (pid uint32, err error) {
			err = withService(func(s *mgr.Service) error {
				q, err := s.Query()
				pid = q.ProcessId
				return err
			})
			return pid, err
		},
		portPID: func() (uint32, error) { return tcpPortOwner(at) },
		status:  func(ctx context.Context) (string, error) { return readStatus(ctx, at) },
		logFile: log,
	}
}

// stateLimit is how long a step of the service may take. It stops within StopLimit.
const stateLimit = time.Minute

// stopInstalled stops the service, if it runs, and returns when it has stopped.
func stopInstalled(s *mgr.Service) error {
	asked := false
	for end := time.Now().Add(stateLimit); ; time.Sleep(50 * time.Millisecond) {
		q, err := s.Query()
		if err != nil {
			return err
		}
		if q.State == svc.Stopped {
			return nil
		}
		// While it starts or already stops, Windows takes no command: wait then.
		if !asked && q.State == svc.Running {
			_, err := s.Control(svc.Stop)
			switch {
			case err == nil:
				asked = true
			case errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE), errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL):
			default:
				return err
			}
		}
		if time.Now().After(end) {
			return fmt.Errorf("the service did not stop within %v", stateLimit)
		}
	}
}

// startInstalled starts the service, unless it runs, and returns when it has done its
// own checks and runs. The error is a didNotRun when Windows did not start it at all.
func startInstalled(s *mgr.Service) error {
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return didNotRun{err}
	}
	for end := time.Now().Add(stateLimit); ; time.Sleep(50 * time.Millisecond) {
		q, err := s.Query()
		switch {
		case err != nil:
			return err
		case q.State == svc.Running:
			return nil
		case q.State == svc.Stopped:
			return stoppedWith(q)
		case time.Now().After(end):
			return fmt.Errorf("the service did not start within %v", stateLimit)
		}
	}
}

// stoppedWith is the error of a service that ended while it started.
func stoppedWith(q svc.Status) error {
	if q.ServiceSpecificExitCode != 0 { // the number of its event
		for _, e := range winservice.Events() {
			if e.ID == q.ServiceSpecificExitCode {
				return fmt.Errorf("the service ended at once: %s", e.Text)
			}
		}
	}
	return fmt.Errorf("the service ended at once with the code %d (%d)", q.Win32ExitCode, q.ServiceSpecificExitCode)
}

// iphlpapi is always loaded from the system's own directory.
var (
	iphlpapi            = windows.NewLazySystemDLL("iphlpapi.dll")
	getExtendedTCPTable = iphlpapi.NewProc("GetExtendedTcpTable")
)

// tcpTableOwnerPIDListener asks for the sockets that listen, with their processes.
const tcpTableOwnerPIDListener = 3

// tcpPortOwner returns the process that answers at the address at. The standard
// library has no call for it: Windows has a table for each address family.
func tcpPortOwner(at netip.AddrPort) (uint32, error) {
	var all []listener
	for _, family := range []uintptr{windows.AF_INET, windows.AF_INET6} {
		b, err := tcpTable(family)
		if family == windows.AF_INET6 && errors.Is(err, windows.ERROR_NOT_SUPPORTED) {
			continue // this machine has no IPv6
		}
		if err != nil {
			return 0, err
		}
		some, err := parseListeners(b, family == windows.AF_INET6)
		if err != nil {
			return 0, err
		}
		all = append(all, some...)
	}
	return portOwner(all, at)
}

func tcpTable(family uintptr) ([]byte, error) {
	size := uint32(4096)
	for {
		b := make([]byte, size)
		r, _, _ := getExtendedTCPTable.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&size)), 0, family, tcpTableOwnerPIDListener, 0) //nolint:gosec // the call needs the addresses
		switch err := windows.Errno(r); {
		case r == 0:
			return b, nil
		case !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) || int(size) <= len(b):
			return nil, fmt.Errorf("GetExtendedTcpTable: %w", err)
		}
	}
}
