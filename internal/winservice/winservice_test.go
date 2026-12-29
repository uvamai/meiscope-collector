package winservice

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
)

const (
	ownSID   = "S-1-5-80-1-2-3-4-5"
	logonSID = "S-1-5-5-0-209019280"
)

func goodToken() Token {
	return Token{
		User:       ownSID,
		Groups:     []string{"S-1-1-0", "S-1-5-32-545", "S-1-5-6", logonSID, "S-1-5-80-0"},
		Privileges: []string{Privilege},
		Restricted: []string{ownSID, "S-1-1-0", logonSID, "S-1-5-33"},
	}
}

func TestCheckToken(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*Token)
		want   Event // zero: accepted
	}{
		"as it is":                         {func(*Token) {}, Event{}},
		"another order":                    {func(k *Token) { slices.Reverse(k.Restricted) }, Event{}},
		"the system":                       {func(k *Token) { k.User = "S-1-5-18" }, WrongAccount},
		"a person":                         {func(k *Token) { k.User = "S-1-5-21-1-2-3-1001" }, WrongAccount},
		"another service":                  {func(k *Token) { k.User = ownSID + "6" }, WrongAccount},
		"nobody":                           {func(k *Token) { k.User = "" }, WrongAccount},
		"an administrator":                 {func(k *Token) { k.Groups = append(k.Groups, "S-1-5-32-544") }, Administrator},
		"no groups were read":              {func(k *Token) { k.Groups = nil }, Administrator},
		"a second privilege":               {func(k *Token) { k.Privileges = append(k.Privileges, "SeImpersonatePrivilege") }, Privileges},
		"another privilege":                {func(k *Token) { k.Privileges = []string{"SeImpersonatePrivilege"} }, Privileges},
		"no privilege":                     {func(k *Token) { k.Privileges = nil }, Privileges},
		"not restricted":                   {func(k *Token) { k.Restricted = nil }, NotRestricted},
		"restricted, but not to itself":    {func(k *Token) { k.Restricted = k.Restricted[1:] }, NotRestricted},
		"users count for the restriction":  {func(k *Token) { k.Restricted = append(k.Restricted, "S-1-5-32-545") }, NotRestricted},
		"another service counts for it":    {func(k *Token) { k.Restricted = append(k.Restricted, ownSID+"6") }, NotRestricted},
		"a second logon counts for it too": {func(k *Token) { k.Restricted = append(k.Restricted, "S-1-5-5-0-7") }, NotRestricted},
	} {
		k := goodToken()
		c.change(&k)
		err := CheckToken(k, ownSID)
		if c.want == (Event{}) {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err == nil || EventOf(err) != c.want {
			t.Errorf("%s: %v, want event %d", name, err, c.want.ID)
		}
	}
}

func TestCheckInstalled(t *testing.T) {
	const exe = `C:\Program Files\Meiscope Collector\meiscope-collector.exe`
	good := Installed{Type: 0x10, Account: Account, Command: `"` + exe + `" service run`}
	for name, c := range map[string]struct {
		change func(*Installed)
		want   string // empty: accepted
	}{
		"as it is":                {func(*Installed) {}, ""},
		"other letters":           {func(i *Installed) { i.Account = strings.ToLower(i.Account); i.Command = strings.ToUpper(i.Command) }, ""},
		"the system":              {func(i *Installed) { i.Account = "LocalSystem" }, "account"},
		"another service":         {func(i *Installed) { i.Account += "2" }, "account"},
		"no account":              {func(i *Installed) { i.Account = "" }, "account"},
		"shares its process":      {func(i *Installed) { i.Type = 0x20 }, "process"},
		"may show a window":       {func(i *Installed) { i.Type = 0x110 }, "process"},
		"no quotes":               {func(i *Installed) { i.Command = exe + " service run" }, "program"},
		"another program":         {func(i *Installed) { i.Command = `"C:\other.exe" service run` }, "program"},
		"another command":         {func(i *Installed) { i.Command = `"` + exe + `" run` }, "program"},
		"more after the command":  {func(i *Installed) { i.Command += " --x" }, "program"},
		"something before it all": {func(i *Installed) { i.Command = `cmd /c ` + i.Command }, "program"},
	} {
		i := good
		c.change(&i)
		err := i.Check(exe)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Every event has its own number, which Windows can show without a file of
// messages of its own (1 to 1000), and a text without a place for a value.
func TestEvents(t *testing.T) {
	seen := map[uint32]bool{}
	for _, e := range Events() {
		if e.ID == 0 || e.ID > 1000 || seen[e.ID] {
			t.Errorf("number %d", e.ID)
		}
		seen[e.ID] = true
		if e.Text == "" || strings.ContainsAny(e.Text, "%\n") || !strings.HasSuffix(e.Text, ".") {
			t.Errorf("%d: %q", e.ID, e.Text)
		}
		if e.Level != Info && e.Level != Warning && e.Level != Error {
			t.Errorf("%d: level %d", e.ID, e.Level)
		}
	}
	if len(seen) < 20 {
		t.Errorf("%d events", len(seen))
	}
}

func TestEventOf(t *testing.T) {
	_, notThere := os.Open(filepath.Join(t.TempDir(), "host.example"))
	for name, c := range map[string]struct {
		err  error
		want Event
	}{
		"a refusal":     {fmt.Errorf("start: %w", Refuse(BadSettings, errors.New("line 2"))), BadSettings},
		"the port":      {fmt.Errorf("listen: %w", &net.OpError{Op: "listen", Err: errors.New("in use")}), PortTaken},
		"another call":  {&net.OpError{Op: "dial", Err: errors.New("refused")}, Failed},
		"anything else": {notThere, Failed},
		"no error":      {nil, Failed}, // it ended although nobody stopped it
	} {
		if got := EventOf(c.err); got != c.want {
			t.Errorf("%s: event %d, want %d", name, got.ID, c.want.ID)
		}
	}
	if err := Refuse(BadSettings, errors.New("line 2")); !strings.Contains(err.Error(), "line 2") {
		t.Errorf("the reason is lost: %v", err)
	}
}

func TestReporter(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC))
	var got []uint32
	r := NewReporter(clk, func(e Event) error { got = append(got, e.ID); return nil })
	step := func(after time.Duration, e Event, want ...uint32) {
		t.Helper()
		clk.Advance(after)
		got = nil
		r.Report(e)
		if !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	step(0, LogFailed, LogFailed.ID)
	step(59*time.Minute, LogFailed)
	step(0, CertificateRefused, CertificateRefused.ID) // each by itself
	step(time.Minute, LogFailed, LogFailed.ID)         // an hour after the last one
	step(-24*time.Hour, LogFailed, LogFailed.ID)       // the clock was set back
	step(time.Minute, LogFailed)

	// One that could not be written is tried again the next time.
	calls := 0
	r = NewReporter(clk, func(Event) error { calls++; return errors.New("no event log") })
	r.Report(Started)
	r.Report(Started)
	if calls != 2 {
		t.Fatalf("%d calls", calls)
	}

	// Commands, and the collector on other systems, have none.
	Report(context.Background(), Started)
	got = nil
	r = NewReporter(clk, func(e Event) error { got = append(got, e.ID); return nil })
	Report(WithReporter(context.Background(), r), Started)
	if !slices.Equal(got, []uint32{Started.ID}) {
		t.Fatalf("got %v", got)
	}
}

type brokenWriter struct {
	err, rotation error
	lines         int
}

func (b *brokenWriter) Write(p []byte) (int, error) { b.lines++; return len(p), b.err }
func (b *brokenWriter) RotationError() error        { return b.rotation }

func TestWatchLog(t *testing.T) {
	for name, c := range map[string]struct {
		w    brokenWriter
		want int
	}{
		"good":            {brokenWriter{}, 0},
		"not written":     {brokenWriter{err: errors.New("disk full")}, 1},
		"grows too large": {brokenWriter{rotation: errors.New("in use")}, 1},
	} {
		n := 0
		r := NewReporter(clock.System{}, func(e Event) error {
			if e == LogFailed {
				n++
			}
			return nil
		})
		w := WatchLog(&c.w, r)
		if _, err := io.WriteString(w, "a line\n"); !errors.Is(err, c.w.err) || c.w.lines != 1 || n != c.want {
			t.Errorf("%s: %v, %d lines, %d events", name, err, c.w.lines, n)
		}
	}
}

func TestSupervise(t *testing.T) {
	failed := errors.New("failed")
	untilStopped := func(ctx context.Context) error { <-ctx.Done(); return nil }

	stop := make(chan struct{})
	if o := Supervise(context.Background(), stop, clock.System{}, func(context.Context) error { return failed }); !errors.Is(o.Err, failed) || o.Asked || o.Late {
		t.Errorf("it ended by itself: %+v", o)
	}
	close(stop)
	if o := Supervise(context.Background(), stop, clock.System{}, untilStopped); o.Err != nil || !o.Asked || o.Late {
		t.Errorf("it was stopped: %+v", o)
	}
	if o := Supervise(context.Background(), stop, clock.System{}, func(ctx context.Context) error { <-ctx.Done(); return failed }); !errors.Is(o.Err, failed) || !o.Asked || o.Late {
		t.Errorf("it was stopped and failed then: %+v", o)
	}

	// It does not stop: after the limit nobody waits any more.
	clk := clock.NewManual(time.Now())
	hang := make(chan struct{})
	defer close(hang)
	done := make(chan Outcome)
	go func() {
		done <- Supervise(context.Background(), stop, clk, func(context.Context) error { <-hang; return nil })
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := clk.WaitSleepers(ctx, 1); err != nil {
		t.Fatal(err)
	}
	clk.Advance(StopLimit - time.Second)
	select {
	case o := <-done:
		t.Fatalf("too early: %+v", o)
	case <-time.After(50 * time.Millisecond):
	}
	clk.Advance(time.Second)
	select {
	case o := <-done:
		if !o.Late || !o.Asked {
			t.Errorf("%+v", o)
		}
	case <-ctx.Done():
		t.Fatal("it waits without a limit")
	}
}

func TestOpenCrashLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crash.log")
	write := func(text string) string {
		t.Helper()
		f, err := OpenCrashLog(path)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.WriteString(text)
		if err := errors.Join(err, f.Close()); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(path) //nolint:gosec // a path of the test
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if got := write("one "); got != "one " {
		t.Fatalf("%q", got)
	}
	if got := write("two"); got != "one two" {
		t.Fatalf("an old crash is lost: %q", got)
	}
	if err := os.WriteFile(path, make([]byte, crashLimit), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := write("x"); len(got) != crashLimit+1 {
		t.Fatalf("%d bytes: emptied at the limit, not over it", len(got))
	}
	if got := write("new"); got != "new" {
		t.Fatalf("%d bytes: not emptied", len(got))
	}
}
