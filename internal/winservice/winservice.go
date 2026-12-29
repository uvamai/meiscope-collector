// Package winservice is the collector as a Windows service: what its account may
// be, what it writes to the event log of Windows, and how it stops.
//
// The rules are plain Go and are tested on every system. What asks Windows is
// built for Windows only.
package winservice

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
)

const (
	// Name is the name of the service, and of its source in the event log.
	Name = "MeiscopeCollector"
	// Account is the virtual account of the service. It has no password, and
	// Windows makes it with the service.
	Account = `NT SERVICE\` + Name
	// Privilege is the only one that the service has: it lets it pass through
	// folders, which every user may.
	Privilege = "SeChangeNotifyPrivilege"
	// Arguments follow the program in the command line of the service.
	Arguments = "service run"

	// StopLimit is how long the service may take to stop.
	StopLimit = 20 * time.Second

	crashLimit = 1 << 20
)

const (
	administratorsSID = "S-1-5-32-544"
	everyoneSID       = "S-1-1-0"
	writeRestricted   = "S-1-5-33"
	logonPrefix       = "S-1-5-5-"
)

// Token says who runs a process and what it may do. All are SIDs, except the
// names of the privileges.
type Token struct {
	User       string
	Groups     []string // every one, whatever it counts for
	Privileges []string // also those that are switched off
	Restricted []string // for a write one of these needs the right too; none: no restriction
}

// CheckToken refuses a process that is not the service with the account sid, or
// that may do more than the service needs. The error has the event.
func CheckToken(t Token, sid string) error {
	if t.User != sid {
		return Refuse(WrongAccount, fmt.Errorf("it runs as %s", t.User))
	}
	// Everybody is in some group, so none at all means that they were not read.
	if len(t.Groups) == 0 || slices.Contains(t.Groups, administratorsSID) {
		return Refuse(Administrator, fmt.Errorf("%d groups", len(t.Groups)))
	}
	if !slices.Equal(t.Privileges, []string{Privilege}) {
		return Refuse(Privileges, fmt.Errorf("it has %q", t.Privileges))
	}
	logons := 0
	for _, s := range t.Restricted {
		switch {
		case s == sid, s == everyoneSID, s == writeRestricted:
		case strings.HasPrefix(s, logonPrefix) && logons == 0:
			logons++
		default:
			return Refuse(NotRestricted, fmt.Errorf("%s counts for the restriction", s))
		}
	}
	if !slices.Contains(t.Restricted, sid) {
		return Refuse(NotRestricted, errors.New("it is not restricted to itself"))
	}
	return nil
}

// Installed is what Windows has in its list of services.
type Installed struct {
	Type             uint32
	Account, Command string
}

const ownProcess = 0x10

// Check refuses a service that is not the one the installer makes for the program
// exe.
func (i Installed) Check(exe string) error {
	if err := i.CheckAccount(); err != nil {
		return err
	}
	if !strings.EqualFold(i.Command, CommandLine(exe)) {
		return fmt.Errorf("the service %s starts another program than this one: %s, not %s", Name, i.Command, CommandLine(exe))
	}
	return nil
}

// CheckAccount is Check without the program.
func (i Installed) CheckAccount() error {
	if !strings.EqualFold(i.Account, Account) {
		return fmt.Errorf("the service %s has the account %q, not %s", Name, i.Account, Account)
	}
	if i.Type != ownProcess {
		return fmt.Errorf("the service %s has the type %#x: it must have a process of its own", Name, i.Type)
	}
	return nil
}

// CommandLine is what Windows starts. Without the quotes it would try the parts of
// a path with a space first.
func CommandLine(exe string) string { return `"` + exe + `" ` + Arguments }

// Outcome says how the collector ended.
type Outcome struct {
	Err   error
	Asked bool // somebody stopped it
	Late  bool // it did not stop in time and still runs
}

// Supervise runs the collector until it ends or stop is closed. Then it has
// StopLimit. All writes to the disk are made for the case that the process ends
// in the middle, so ending it then is safe.
func Supervise(ctx context.Context, stop <-chan struct{}, clk clock.Clock, run func(context.Context) error) Outcome {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	ended := make(chan error, 1)
	go func() { ended <- run(runCtx) }()
	select {
	case err := <-ended:
		return Outcome{Err: err}
	case <-stop:
	}
	cancel()
	limit := make(chan struct{})
	waitCtx, stopWaiting := context.WithCancel(ctx)
	defer stopWaiting()
	go func() {
		if clk.Sleep(waitCtx, StopLimit) == nil {
			close(limit)
		}
	}()
	select {
	case err := <-ended:
		return Outcome{Err: err, Asked: true}
	case <-limit:
		return Outcome{Asked: true, Late: true}
	}
}

// OpenCrashLog opens the file for the text that Go writes when the program
// crashes; a service has no standard error. It keeps what is there up to a limit.
func OpenCrashLog(path string) (*os.File, error) {
	flags := os.O_CREATE | os.O_WRONLY | os.O_APPEND
	if st, err := os.Stat(path); err == nil && st.Size() > crashLimit {
		// Windows does not let a file be emptied that is only open for appending.
		if err := os.Truncate(path, 0); err != nil {
			return nil, err
		}
	}
	return os.OpenFile(path, flags, 0o600) //nolint:gosec // a file of the collector
}

// watchedLog is a log whose failure somebody has to hear of elsewhere.
type watchedLog struct {
	w io.Writer
	r *Reporter
}

// WatchLog passes lines on to w and reports when one was not written, or when the
// file can only grow because it cannot be put aside.
func WatchLog(w io.Writer, r *Reporter) io.Writer { return watchedLog{w, r} }

func (l watchedLog) Write(p []byte) (int, error) {
	n, err := l.w.Write(p)
	bad := err != nil
	if f, ok := l.w.(interface{ RotationError() error }); ok && f.RotationError() != nil {
		bad = true
	}
	if bad {
		l.r.Report(LogFailed)
	}
	return n, err
}
