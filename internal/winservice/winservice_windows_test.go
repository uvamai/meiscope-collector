package winservice

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"github.com/uvamai/meiscope-collector/internal/clock"
)

// TestEventOfWhatWindowsSays: the numbers in EventOf are the ones that Windows gives
// a program that cannot listen.
func TestEventOfWhatWindowsSays(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // of this machine
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()

	// A program can ask Windows for a port of its own.
	alone, err := windows.Socket(windows.AF_INET, windows.SOCK_STREAM, windows.IPPROTO_TCP)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = windows.Closesocket(alone) }()
	const exclusive = ^windows.SO_REUSEADDR // SO_EXCLUSIVEADDRUSE
	if err := errors.Join(windows.SetsockoptInt(alone, windows.SOL_SOCKET, exclusive, 1), windows.Bind(alone, &windows.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}), windows.Listen(alone, 1)); err != nil {
		t.Fatal(err)
	}
	own, err := windows.Getsockname(alone)
	if err != nil {
		t.Fatal(err)
	}
	held := net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: own.(*windows.SockaddrInet4).Port}

	for name, c := range map[string]struct {
		addr string
		want Event
	}{
		"taken":                      {taken.Addr().String(), PortTaken},
		"held alone":                 {held.String(), PortTaken},
		"no address of this machine": {"192.0.2.1:8090", NoAddress},
		"a name that is not there":   {"host.invalid:8090", NoAddress},
	} {
		l, err := net.Listen("tcp", c.addr) //nolint:noctx // of this machine
		if err == nil {
			_ = l.Close()
			t.Errorf("%s: it listens", name)
			continue
		}
		if got := EventOf(err); got != c.want {
			t.Errorf("%s: event %d, want %d: %v", name, got.ID, c.want.ID, err)
		}
	}
}

// TestExecute: what Windows asks for and hears while the service stops, for each
// way in which it asks. A shutdown cannot be tried with a real service.
func TestExecute(t *testing.T) {
	const all = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPreShutdown
	for name, cmd := range map[string]svc.Cmd{"stop": svc.Stop, "shutdown": svc.Shutdown, "before a shutdown": svc.PreShutdown} {
		var events []uint32
		release := make(chan struct{})
		ended := 0
		h := handler{
			clk:    clock.System{},
			report: NewReporter(clock.System{}, func(e Event) error { events = append(events, e.ID); return nil }),
			start: func(context.Context) (Job, error) {
				return Job{
					Run:   func(ctx context.Context) error { <-ctx.Done(); <-release; return errors.New("too late to matter") },
					Ended: func(Outcome) { ended++ },
				}, nil
			},
		}
		requests, status := make(chan svc.ChangeRequest), make(chan svc.Status)
		type exit struct {
			specific bool
			code     uint32
		}
		done := make(chan exit, 1)
		go func() {
			specific, code := h.Execute(nil, requests, status)
			done <- exit{specific, code}
		}()
		next := func() svc.Status {
			t.Helper()
			select {
			case s := <-status:
				return s
			case <-time.After(30 * time.Second):
				t.Fatalf("%s: it says nothing", name)
				return svc.Status{}
			}
		}
		if s := next(); s.State != svc.StartPending || s.WaitHint == 0 {
			t.Errorf("%s: first %+v", name, s)
		}
		if s := next(); s.State != svc.Running || s.Accepts != all {
			t.Errorf("%s: %+v while it runs", name, s)
		}
		requests <- svc.ChangeRequest{Cmd: cmd}
		if s := next(); s.State != svc.StopPending || time.Duration(s.WaitHint)*time.Millisecond < StopLimit {
			t.Errorf("%s: %+v while it stops", name, s)
		}
		for n := uint32(1); n <= 2; n++ { // else Windows takes it for dead
			if s := next(); s.State != svc.StopPending || s.CheckPoint != n {
				t.Errorf("%s: sign of life %d is %+v", name, n, s)
			}
		}
		close(release)
		for over := false; !over; {
			select {
			case <-status:
			case e := <-done:
				over = true
				if e.specific || e.code != 0 || ended != 1 || !slices.Equal(events, []uint32{Started.ID, Stopped.ID}) {
					t.Errorf("%s: %+v, ended %d times, events %v", name, e, ended, events)
				}
			case <-time.After(30 * time.Second):
				t.Fatalf("%s: it does not end", name)
			}
		}
	}
}

// TestOwnTokenHasEveryPrivilege: also one that is switched off, which its owner can
// switch on again.
func TestOwnTokenHasEveryPrivilege(t *testing.T) {
	before, err := OwnToken()
	if err != nil {
		t.Fatal(err)
	}
	if len(before.Privileges) < 2 || !slices.Contains(before.Privileges, Privilege) {
		t.Fatalf("an administrator has %q", before.Privileges)
	}
	var own windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &own); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = own.Close() }()
	name, err := windows.UTF16PtrFromString("SeSystemtimePrivilege")
	if err != nil {
		t.Fatal(err)
	}
	p := windows.Tokenprivileges{PrivilegeCount: 1}
	if err := windows.LookupPrivilegeValue(nil, name, &p.Privileges[0].Luid); err != nil {
		t.Fatal(err)
	}
	if err := windows.AdjustTokenPrivileges(own, false, &p, 0, nil, nil); err != nil { // off: no attribute
		t.Fatal(err)
	}
	after, err := OwnToken()
	if err != nil {
		t.Fatal(err)
	}
	if off := fmt.Sprintf("number %d", p.Privileges[0].Luid.LowPart); !slices.Contains(after.Privileges, off) || !slices.Equal(before.Privileges, after.Privileges) {
		t.Errorf("%q, before %q", after.Privileges, before.Privileges)
	}
}
