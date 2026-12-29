package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
)

// waitLimit is how long enrol waits for the restarted service to be enrolled.
const waitLimit = 60 * time.Second

// waitInterval is how often enrol looks at the restarted service.
const waitInterval = time.Second

// enrolService is the collector's Windows service as the enrol command
// drives it after it saved a new identity. The installed build wires it to the
// real service manager and the real TCP table; tests replace it.
type enrolService struct {
	// restart stops the service when it runs, starts it again and returns
	// only when Windows says that it runs. Its error is a didNotRun when the
	// service never came as far as reading the new identity.
	restart func(ctx context.Context) error
	// pid is the process id that the service manager names for the service.
	pid func() (uint32, error)
	// portPID is the process id of the process that serves /status.
	portPID func() (uint32, error)
	// status reads the collector id that the running service reports.
	status func(ctx context.Context) (string, error)
	// logFile is the full path of the service's log, named in the error when
	// the service does not come up in time.
	logFile string
}

// didNotRun is the error of a service that was not started again, so that its log
// cannot have the reason.
type didNotRun struct{ error }

func (e didNotRun) Unwrap() error { return e.error }

// enrolWorked is the sentence of a failed restart: the enrolment itself worked
// and the code is used, so a second code must not be asked for.
const enrolWorked = "The enrolment itself worked and the code is used: do not ask for a second code."

// enrolNotUp wraps err, the reason the restarted service is not enrolled, with
// what the administrator must know: the enrolment worked, the code is used, and
// where to go on. The log is named only when the service ran and could write it.
func enrolNotUp(err error, logFile string) error {
	next := "Look for the reason in the log " + logFile + " and in the event log of Windows, source MeiscopeCollector."
	if errors.As(err, new(didNotRun)) {
		next = "The service did not run with the new identity, so its log does not have the reason. Repair the cause and start the service MeiscopeCollector: it is enrolled then."
	}
	return fmt.Errorf("%w %s %s", fullStop(err), enrolWorked, next)
}

// fullStop is err with exactly one full stop at its end: the texts of Windows have
// one, others do not.
func fullStop(err error) error {
	if strings.HasSuffix(err.Error(), ".") {
		return err
	}
	return fmt.Errorf("%w.", err) //nolint:revive,staticcheck // error-strings: another sentence follows
}

// restartAndWait restarts the service and waits until it is enrolled. Only nil
// means that the service runs and reports the collector id want, and that the
// process that serves /status is the process the service manager names for the
// service.
func restartAndWait(ctx context.Context, svc enrolService, want string, clk clock.Clock) error {
	if err := svc.restart(ctx); err != nil {
		return fmt.Errorf("the service could not be restarted: %w", err)
	}
	deadline := clk.Now().Add(waitLimit)
	for {
		last := enrolledAs(ctx, svc, want)
		if last == nil {
			return nil
		}
		if !clk.Now().Before(deadline) {
			return fmt.Errorf("the service was restarted, but it is not seen as enrolled after %v: %w", waitLimit, last)
		}
		if err := clk.Sleep(ctx, waitInterval); err != nil {
			return err
		}
	}
}

// enrolledAs looks once whether the service runs as the collector want.
func enrolledAs(ctx context.Context, svc enrolService, want string) error {
	id, err := svc.status(ctx)
	if err != nil {
		return err
	}
	if id != want {
		return fmt.Errorf("/status reports collector %s, not %s", id, want)
	}
	pid, err := svc.pid()
	if err != nil {
		return fmt.Errorf("the service manager does not name a process: %w", err)
	}
	port, err := svc.portPID()
	if err != nil {
		return fmt.Errorf("the process that holds the port could not be read: %w", err)
	}
	if pid != port {
		return fmt.Errorf("the process at the port is %d, the service %d", port, pid)
	}
	return nil
}

// healthTarget is where a program of this machine reaches the address addr on which
// the service listens. Only an address that stands for all of them is asked at the
// loopback; the service is not there when it listens on another one.
func healthTarget(addr string) (netip.AddrPort, error) {
	a, err := net.ResolveTCPAddr("tcp", addr) // chooses as net.Listen does
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("MEISCOPE_HEALTH_ADDR: %w", err)
	}
	if a.Port == 0 {
		return netip.AddrPort{}, errors.New("MEISCOPE_HEALTH_ADDR: the port 0 stands for any port, so nobody can ask the service")
	}
	at := a.AddrPort()
	ip := at.Addr().Unmap()
	if !ip.IsValid() || ip.IsUnspecified() {
		ip = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	}
	return netip.AddrPortFrom(ip, at.Port()), nil
}

// statusClient calls only the address at of this machine and takes no proxy,
// whatever the machine or the settings say.
func statusClient(at netip.AddrPort) *http.Client {
	var d net.Dialer
	return &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			Proxy:             func(*http.Request) (*url.URL, error) { return nil, nil },
			DisableKeepAlives: true, // each time the service that runs now
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return d.DialContext(ctx, network, at.String())
			},
		},
	}
}

// readStatus asks the service at the address at for its collector id.
func readStatus(ctx context.Context, at netip.AddrPort) (string, error) {
	// The name localhost, also for another address of this machine: the service
	// answers /status only to a program here that calls it so (listenerGuard).
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://localhost:%d/status", at.Port()), nil)
	if err != nil {
		return "", err
	}
	resp, err := statusClient(at).Do(req)
	if err != nil {
		return "", fmt.Errorf("the service does not answer: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound { // only an enrolled collector serves it
		return "", errors.New("the service answers and says that it is not enrolled")
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("/status answers with HTTP %d", resp.StatusCode)
	}
	var st struct {
		Enrolled    bool   `json:"enrolled"`
		CollectorID string `json:"collector_id"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&st); err != nil {
		return "", fmt.Errorf("the answer of /status cannot be read: %w", err)
	}
	if !st.Enrolled {
		return "", errors.New("the service answers and says that it is not enrolled")
	}
	return st.CollectorID, nil
}

// listener is a row of the table of Windows with the sockets that listen.
type listener struct {
	at  netip.AddrPort
	pid uint32
}

// parseListeners reads the table as GetExtendedTcpTable gives it for one address
// family: the number of rows, then the rows. Ports are in network byte order in the
// first two bytes of their field.
func parseListeners(b []byte, v6 bool) ([]listener, error) {
	row, addr, port, pid := 24, 4, 8, 20
	if v6 {
		row, addr, port, pid = 56, 0, 20, 52
	}
	if len(b) < 4 {
		return nil, errors.New("the table of Windows with the listening sockets is cut short")
	}
	n := int(binary.LittleEndian.Uint32(b))
	b = b[4:]
	if n < 0 || n > len(b)/row {
		return nil, errors.New("the table of Windows with the listening sockets is cut short")
	}
	out := make([]listener, 0, n)
	for ; n > 0; n, b = n-1, b[row:] {
		ip := netip.AddrFrom4([4]byte(b[addr : addr+4]))
		if v6 {
			ip = netip.AddrFrom16([16]byte(b[addr : addr+16]))
		}
		out = append(out, listener{netip.AddrPortFrom(ip, binary.BigEndian.Uint16(b[port:])), binary.LittleEndian.Uint32(b[pid:])})
	}
	return out, nil
}

// portOwner is the process that answers at the address at. When several listen on
// the port, Windows gives a connection to the one with exactly this address first,
// then to one that takes all addresses of the family, then to one that takes both
// families.
func portOwner(all []listener, at netip.AddrPort) (uint32, error) {
	ip := at.Addr().WithZone("")
	for _, want := range []netip.Addr{ip, anyOf(ip), netip.IPv6Unspecified()} {
		for _, l := range all {
			if l.at.Port() == at.Port() && l.at.Addr() == want {
				return l.pid, nil
			}
		}
	}
	return 0, fmt.Errorf("no process listens at %s", at)
}

func anyOf(ip netip.Addr) netip.Addr {
	if ip.Is4() {
		return netip.IPv4Unspecified()
	}
	return netip.IPv6Unspecified()
}
