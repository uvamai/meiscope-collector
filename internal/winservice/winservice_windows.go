package winservice

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/uvamai/meiscope-collector/internal/clock"
)

// OwnToken reads the token of this process.
func OwnToken() (Token, error) {
	var t Token
	own := windows.GetCurrentProcessToken()
	u, err := own.GetTokenUser()
	if err != nil {
		return t, err
	}
	t.User = u.User.Sid.String()
	if t.Groups, err = sids(own, windows.TokenGroups); err != nil {
		return t, err
	}
	if t.Restricted, err = sids(own, windows.TokenRestrictedSids); err != nil {
		return t, err
	}
	b, err := information(own, windows.TokenPrivileges)
	if err != nil {
		return t, err
	}
	name, err := windows.UTF16PtrFromString(Privilege)
	if err != nil {
		return t, err
	}
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, name, &luid); err != nil {
		return t, err
	}
	for _, p := range (*windows.Tokenprivileges)(unsafe.Pointer(&b[0])).AllPrivileges() { //nolint:gosec // as Windows lays it out
		if p.Luid == luid {
			t.Privileges = append(t.Privileges, Privilege)
		} else {
			t.Privileges = append(t.Privileges, fmt.Sprintf("number %d", p.Luid.LowPart))
		}
	}
	runtime.KeepAlive(b)
	return t, nil
}

// information reads one part of a token. The result starts where a pointer may.
func information(t windows.Token, class uint32) ([]uint64, error) {
	b := make([]uint64, 128)
	for {
		size := uint32(8 * len(b)) //nolint:gosec // small
		n := size
		err := windows.GetTokenInformation(t, class, (*byte)(unsafe.Pointer(&b[0])), size, &n) //nolint:gosec // the call needs the address
		if err == nil {
			return b, nil
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) || n <= size {
			return nil, err
		}
		b = make([]uint64, n/8+1)
	}
}

func sids(t windows.Token, class uint32) ([]string, error) {
	b, err := information(t, class)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, g := range (*windows.Tokengroups)(unsafe.Pointer(&b[0])).AllGroups() { //nolint:gosec // as Windows lays it out
		out = append(out, g.Sid.String())
	}
	runtime.KeepAlive(b)
	return out, nil
}

// Restrict takes from the service what it does not need: every privilege but one,
// and the right to write where not the service itself or everybody may. It counts
// from the next start of the service.
func Restrict(s *mgr.Service) error {
	kind := uint32(windows.SERVICE_SID_TYPE_RESTRICTED)
	if err := configure(s, windows.SERVICE_CONFIG_SERVICE_SID_INFO, unsafe.Pointer(&kind)); err != nil { //nolint:gosec // the call needs the address
		return fmt.Errorf("the type of the service: %w", err)
	}
	list, err := windows.UTF16FromString(Privilege)
	if err != nil {
		return err
	}
	list = append(list, 0) // the end of the list
	privileges := struct{ list *uint16 }{&list[0]}
	if err := configure(s, windows.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, unsafe.Pointer(&privileges)); err != nil { //nolint:gosec // as above
		return fmt.Errorf("the privileges of the service: %w", err)
	}
	return nil
}

// Harden does what Restrict does and says when Windows starts the service again
// and how long it waits for it when the machine is shut down.
func Harden(s *mgr.Service) error {
	if err := Restrict(s); err != nil {
		return err
	}
	restart := func(after time.Duration) mgr.RecoveryAction {
		return mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: after}
	}
	const day = 24 * 60 * 60
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{restart(5 * time.Second), restart(30 * time.Second), restart(5 * time.Minute)}, day); err != nil {
		return fmt.Errorf("the restart of the service: %w", err)
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf("the restart of the service after an error: %w", err)
	}
	wait := uint32((StopLimit + 10*time.Second) / time.Millisecond)                                      //nolint:gosec // 30 s
	if err := configure(s, windows.SERVICE_CONFIG_PRESHUTDOWN_INFO, unsafe.Pointer(&wait)); err != nil { //nolint:gosec // as above
		return fmt.Errorf("the time to shut down: %w", err)
	}
	return nil
}

func configure(s *mgr.Service, what uint32, value unsafe.Pointer) error {
	return windows.ChangeServiceConfig2(s.Handle, what, (*byte)(value))
}

// NewEventLog returns a Reporter for the event log of Windows. When that cannot be
// opened its events are lost: a collector that works must not stop for them.
func NewEventLog() *Reporter {
	log, err := eventlog.Open(Name)
	return NewReporter(clock.System{}, func(e Event) error {
		if err != nil {
			return err
		}
		write := log.Error
		switch e.Level {
		case Info:
			write = log.Info
		case Warning:
			write = log.Warning
		case Error:
		}
		return write(e.ID, e.Text)
	})
}

// Job is the collector after its checks.
type Job struct {
	Run func(context.Context) error
	// Ended is called once with what Run returned, before the service ends.
	Ended func(Outcome)
}

// errByHand is for somebody who starts the command of the service.
var errByHand = errors.New("only Windows starts this command, as the service " + Name + `. Use in a PowerShell window opened as administrator: Start-Service ` + Name)

// Run is the service. start checks everything and returns the job; it gets the
// context of the job, with the events.
func Run(start func(ctx context.Context) (Job, error)) error {
	service, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if !service {
		return errByHand
	}
	return svc.Run(Name, handler{start: start, report: NewEventLog(), clk: clock.System{}})
}

type handler struct {
	start  func(context.Context) (Job, error)
	report *Reporter
	clk    clock.Clock
}

const (
	accepted = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPreShutdown
	// A sign of life comes much more often than this.
	waitHint = uint32((StopLimit + 5*time.Second) / time.Millisecond)
	alive    = 2 * time.Second
)

// Execute implements svc.Handler. The exit code of the service is the number of
// the event. After a stop that somebody asked for it is 0, whatever happened:
// Windows would start a service that ended with an error again.
func (h handler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (specific bool, code uint32) {
	ctx := WithReporter(context.Background(), h.report)
	status <- svc.Status{State: svc.StartPending, WaitHint: waitHint}
	job, err := h.start(ctx)
	if err != nil {
		e := EventOf(err)
		h.report.Report(e)
		return true, e.ID
	}
	h.report.Report(Started)
	now := svc.Status{State: svc.Running, Accepts: accepted}
	status <- now

	stop, ended := make(chan struct{}), make(chan Outcome, 1)
	go func() { ended <- Supervise(ctx, stop, h.clk, job.Run) }()
	tick := time.NewTicker(alive)
	defer tick.Stop()
	for {
		select {
		case r := <-requests:
			switch r.Cmd {
			case svc.Interrogate:
				status <- now
			case svc.Stop, svc.Shutdown, svc.PreShutdown:
				if now.State == svc.Running {
					now = svc.Status{State: svc.StopPending, WaitHint: waitHint}
					status <- now
					close(stop)
				}
			default: // not accepted, so not sent
			}
		case <-tick.C:
			if now.State == svc.StopPending {
				now.CheckPoint++
				status <- now
			}
		case o := <-ended:
			job.Ended(o)
			switch {
			case o.Late:
				h.report.Report(StoppedLate)
			case o.Asked:
				h.report.Report(Stopped)
			default:
				e := EventOf(o.Err)
				h.report.Report(e)
				return true, e.ID
			}
			return false, 0
		}
	}
}
