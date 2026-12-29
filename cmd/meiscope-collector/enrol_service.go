package main

import (
	"context"
	"fmt"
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
	// only when Windows says that it runs.
	restart func(ctx context.Context) error
	// pid is the process id that the service manager names for the service.
	pid func() (uint32, error)
	// portPID is the process id of the process that holds the port that
	// serves /status.
	portPID func() (uint32, error)
	// status reads the collector id that the running service reports.
	status func(ctx context.Context) (string, error)
	// logFile is the full path of the service's log, named in the error when
	// the service does not come up in time.
	logFile string
}

// enrolWorked is the sentence of a failed restart: the enrolment itself worked
// and the code is used, so a second code must not be asked for.
const enrolWorked = "The enrolment itself worked and the code is used: do not ask for a second code."

// enrolNotUp wraps err, the reason the restarted service is not enrolled, with
// what the administrator must know: the enrolment worked, the code is used,
// and the log has the reason.
func enrolNotUp(err error, logFile string) error {
	return fmt.Errorf("%w. %s The log %s says why the service is not enrolled.", err, enrolWorked, logFile) //nolint:revive,staticcheck // error-strings: this text is read by an administrator and has two sentences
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
	var last string
	for {
		id, err := svc.status(ctx)
		switch {
		case err != nil:
			last = fmt.Sprintf("/status did not answer: %v", err)
		case id != want:
			last = fmt.Sprintf("/status reports collector %s, not %s", id, want)
		default:
			pid, perr := svc.pid()
			port, qerr := svc.portPID()
			switch {
			case perr != nil:
				last = fmt.Sprintf("the service manager does not name a process: %v", perr)
			case qerr != nil:
				last = fmt.Sprintf("the process that holds the port could not be read: %v", qerr)
			case pid != port:
				last = fmt.Sprintf("the process at the port is %d, the service %d", port, pid)
			default:
				return nil
			}
		}
		if !clk.Now().Before(deadline) {
			return fmt.Errorf("the service was restarted, but it is not enrolled after %v: %s", waitLimit, last)
		}
		if err := clk.Sleep(ctx, waitInterval); err != nil {
			return err
		}
	}
}
