package winservice

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
)

// Level is how bad an event is.
type Level int

// The levels.
const (
	Info Level = iota
	Warning
	Error
)

// Event is an entry in the event log of Windows, which more people and programs
// read than the log of the collector. Its text is constant: it holds no name, no
// address and no error text. Monitoring uses the numbers, so they never change. Only
// StateNotDeleted has something after its text (Listing).
type Event struct {
	ID    uint32
	Level Level
	Text  string
}

const (
	repair  = " The service was not started. Repair the installation."
	prepare = " The service was not started. Run as administrator: meiscope-collector service prepare. It makes what is missing and says what else is wrong."
)

// The events.
var (
	Started     = Event{1, Info, "The Meiscope collector started."}
	Stopped     = Event{2, Info, "The Meiscope collector stopped."}
	StoppedLate = Event{3, Warning, "The Meiscope collector did not stop within 20 seconds and was ended. What it had saved is complete."}

	NotEnrolled        = Event{10, Warning, "This Meiscope collector is not enrolled. It collects and sends nothing. Run as administrator: meiscope-collector enrol."}
	CertificateRefused = Event{11, Error, "The core refuses the certificate of this Meiscope collector: it was probably revoked or retired in the portal. Nothing is scanned or sent."}
	CertificateExpired = Event{12, Error, "By the clock of this machine the certificate of the Meiscope collector has expired. Nothing is scanned or sent. Check the clock first. Enrol again only if the clock is right."}
	LogFailed          = Event{13, Error, "The Meiscope collector cannot write or rotate its log file. It goes on, and lines of its log are lost or the file grows. Look for a full disk or a program that holds the file."}
	CertificateValid   = Event{14, Info, "By the clock of this machine the certificate of the Meiscope collector has not ended any more. The collector goes on by itself."}

	WrongAccount   = Event{20, Error, "The Meiscope collector does not run as its own account NT SERVICE\\MeiscopeCollector, or this could not be found out." + repair}
	Administrator  = Event{21, Error, "The account of the Meiscope collector is an administrator, or this could not be found out." + repair}
	Privileges     = Event{22, Error, "The Meiscope collector has not exactly the one privilege that it needs." + repair}
	NotRestricted  = Event{23, Error, "The service of the Meiscope collector is not of the restricted type." + repair}
	HTTPDebug      = Event{24, Error, "The variable GODEBUG would write passwords to the log of the Meiscope collector. The service was not started. Remove http2debug from it."}
	CrashReport    = Event{25, Error, "With the variable GOTRACEBACK Windows could write the memory of the Meiscope collector, with its keys, to a file. The service was not started. Remove the variable."}
	BadFolder      = Event{26, Error, "The folder of the Meiscope collector in ProgramData is missing or has other rights than the installer gives it." + prepare}
	BadStateFolder = Event{27, Error, "The folder state of the Meiscope collector is missing or has other rights than the installer gives it." + prepare}
	BadLogFolder   = Event{28, Error, "The folder logs of the Meiscope collector is missing or has other rights than the installer gives it, or its files cannot be opened." + prepare}
	BadSettings    = Event{29, Error, "The settings file collector.env of the Meiscope collector is refused." + prepare + " The log file names the line or the setting."}
	DevCredentials = Event{30, Error, "A variable MEISCOPE_DEV_CREDENTIAL is set, which only a development build of the Meiscope collector uses. The service was not started. Remove it."}

	Failed    = Event{40, Error, "The Meiscope collector ended because of an error. Windows starts it again. The log file has the reason."}
	PortTaken = Event{41, Error, "The Meiscope collector cannot listen on its local address, 127.0.0.1:8090 unless MEISCOPE_HEALTH_ADDR names another: another program uses the port, or Windows keeps it for itself. Windows starts the collector again."}
	NoAddress = Event{42, Error, "The Meiscope collector cannot listen on its local address: this machine does not have the address that MEISCOPE_HEALTH_ADDR names, or cannot look up its name. Windows starts the collector again."}

	// Of the installer, which keeps no output of a program that it runs.
	PrepareFailed   = Event{50, Error, "The installer could not make the service of the Meiscope collector ready, so it changes nothing or takes back what it changed. Mostly the folder Meiscope Collector in ProgramData, or something in it, has other rights than the installer gives it. Look at what is in it, move it away as an administrator and install again."}
	PrepareSettings = Event{51, Error, "The settings file collector.env of the Meiscope collector is refused, so the installer changes nothing or takes back what it changed. Correct the file and install again. Where the collector is still installed, run as administrator: meiscope-collector service prepare. It names the line or the setting."}
	StartFailed     = Event{52, Error, "The installer could not start the service of the Meiscope collector. The installation stays. An event before this one says why, if the collector itself refused to start. The way back: remove this version without DELETESTATE=1, then install the MSI of the version before. Settings, state and logs stay."}
	StateDeleted    = Event{53, Info, "The settings, the state and the logs of the removed Meiscope collector were deleted, as DELETESTATE=1 asks for. If Windows takes back the removal after this, the collector needs a new enrolment."}
	StateNotDeleted = Event{54, Error, "The settings, the state and the logs of the removed Meiscope collector were not deleted completely, although DELETESTATE=1 was given. If Windows takes back the removal, the collector may need a new enrolment."}
)

// Listing is e with what stays on the disk after its text: only paths in the folder of
// the collector and the reasons of Windows. Not more than an entry can hold.
func (e Event) Listing(left []string) Event {
	const most = 20
	more := ""
	if len(left) > most {
		more = fmt.Sprintf("\r\nand %d more", len(left)-most)
		left = left[:most]
	}
	for _, l := range left {
		e.Text += "\r\n" + l
	}
	e.Text += more
	return e
}

// Events returns all of them.
func Events() []Event {
	return []Event{
		Started, Stopped, StoppedLate, NotEnrolled, CertificateRefused, CertificateExpired, LogFailed, CertificateValid,
		WrongAccount, Administrator, Privileges, NotRestricted, HTTPDebug, CrashReport, BadFolder, BadStateFolder, BadLogFolder, BadSettings, DevCredentials,
		Failed, PortTaken, NoAddress,
		PrepareFailed, PrepareSettings, StartFailed, StateDeleted, StateNotDeleted,
	}
}

type refusal struct {
	event Event
	err   error
}

func (r *refusal) Error() string { return r.event.Text + " (" + r.err.Error() + ")" }
func (r *refusal) Unwrap() error { return r.err }

// Refuse is the error for a start that is refused with the event e because of err.
func Refuse(e Event, err error) error { return &refusal{e, err} }

// What Windows says about an address on which a program cannot listen. The names
// that package syscall has for them are not the numbers that Windows gives.
const (
	addressInUse  = syscall.Errno(10048) // WSAEADDRINUSE
	addressDenied = syscall.Errno(10013) // WSAEACCES: held by one program alone, or kept by Windows
	addressNoneOf = syscall.Errno(10049) // WSAEADDRNOTAVAIL
)

// EventOf is the event for the error with which the service ended by itself.
func EventOf(err error) Event {
	var r *refusal
	var n *net.OpError
	var name *net.DNSError
	switch {
	case errors.As(err, &r):
		return r.event
	case !errors.As(err, &n) || n.Op != "listen":
	case errors.Is(n, addressInUse), errors.Is(n, addressDenied):
		return PortTaken
	case errors.Is(n, addressNoneOf), errors.As(n, &name):
		return NoAddress
	}
	return Failed
}

// again is how soon the same event is written again.
const again = time.Hour

// Reporter writes events, each at most once an hour.
type Reporter struct {
	write func(Event) error
	clk   clock.Clock

	mu   sync.Mutex
	last map[uint32]time.Time
}

// NewReporter returns a Reporter that writes with write.
func NewReporter(clk clock.Clock, write func(Event) error) *Reporter {
	return &Reporter{write: write, clk: clk, last: map[uint32]time.Time{}}
}

// Report writes e, unless it was written within the last hour. An event that
// cannot be written is lost: there is nobody left to tell.
func (r *Reporter) Report(e Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.clk.Now()
	if last, ok := r.last[e.ID]; ok {
		if since := now.Sub(last); since >= 0 && since < again {
			return
		}
	}
	if r.write(e) == nil {
		r.last[e.ID] = now
	}
}

type key struct{}

// WithReporter returns a context whose Report writes with r.
func WithReporter(ctx context.Context, r *Reporter) context.Context {
	return context.WithValue(ctx, key{}, r)
}

// FromContext returns the Reporter of ctx, or one that writes nothing.
func FromContext(ctx context.Context) *Reporter {
	if r, ok := ctx.Value(key{}).(*Reporter); ok {
		return r
	}
	return NewReporter(clock.System{}, func(Event) error { return nil })
}

// Report writes e when the collector runs as a Windows service.
func Report(ctx context.Context, e Event) {
	FromContext(ctx).Report(e)
}
