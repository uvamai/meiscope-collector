package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/privacy"
)

// openPTY returns the two ends of a new pseudo-terminal: what is written to
// keyboard is typed at terminal, and what the terminal shows is read from
// keyboard.
func openPTY(t *testing.T) (keyboard, terminal *os.File) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("no pseudo-terminal: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	var n uint32
	var unlock int32
	for req, arg := range map[uintptr]unsafe.Pointer{syscall.TIOCSPTLCK: unsafe.Pointer(&unlock), syscall.TIOCGPTN: unsafe.Pointer(&n)} { //nolint:gosec // terminal set-up calls
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, m.Fd(), req, uintptr(arg)); errno != 0 {
			t.Fatal(errno)
		}
	}
	s, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return m, s
}

func echoes(t *testing.T, f *os.File) bool {
	t.Helper()
	st, err := termios(f)
	if err != nil {
		t.Fatal(err)
	}
	return st.Lflag&syscall.ECHO != 0
}

// screen returns everything the terminal has shown so far.
func screen(t *testing.T, keyboard, terminal *os.File) string {
	t.Helper()
	if _, err := terminal.WriteString("marker"); err != nil {
		t.Fatal(err)
	}
	var shown []byte
	for !bytes.Contains(shown, []byte("marker")) {
		b := make([]byte, 256)
		n, err := keyboard.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		shown = append(shown, b[:n]...)
	}
	return string(shown)
}

// waitHidden waits until the command has switched the display off.
func waitHidden(t *testing.T, f *os.File) {
	t.Helper()
	for range 500 {
		if !echoes(t, f) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("the terminal still shows what is typed")
}

// TestCredentialSetDoesNotShowTheTypedValue types a value at a real
// terminal: the terminal shows nothing of it and is as before afterwards.
func TestCredentialSetDoesNotShowTheTypedValue(t *testing.T) {
	const value = "synthetic-typed-value"
	dir := t.TempDir()
	getenv := credEnv(dir)
	var out, errb bytes.Buffer
	if err := credentialCmd(context.Background(), []string{"init"}, nil, &out, &errb, getenv); err != nil {
		t.Fatal(err)
	}
	keyboard, terminal := openPTY(t)
	if !echoes(t, terminal) {
		t.Fatal("a new terminal shows what is typed; this one does not")
	}
	done := make(chan error, 1)
	go func() {
		done <- credentialCmd(context.Background(), []string{"set", "api_token"}, terminal, &out, &errb, getenv)
	}()
	waitHidden(t, terminal)
	if _, err := keyboard.WriteString(value + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !echoes(t, terminal) {
		t.Error("the terminal stays without display")
	}
	for what, s := range map[string]string{"terminal": screen(t, keyboard, terminal), "standard output": out.String(), "standard error": errb.String()} {
		if strings.Contains(s, "typed") {
			t.Errorf("%s shows the value: %q", what, s)
		}
	}
	if !strings.Contains(errb.String(), "value for api_token (not shown): ") {
		t.Errorf("no prompt: %q", errb.String())
	}
	src, _, _ := fileSource(getenv)
	if s, err := src.Get(context.Background(), "api_token"); err != nil || s.Reveal() != value {
		t.Errorf("stored value: %v", err)
	}
}

// TestCredentialSetRefusesAValueATerminalMayCut: a terminal drops the end of
// a long line without an error.
func TestCredentialSetRefusesAValueATerminalMayCut(t *testing.T) {
	dir := t.TempDir()
	getenv := credEnv(dir)
	var out, errb bytes.Buffer
	if err := credentialCmd(context.Background(), []string{"init"}, nil, &out, &errb, getenv); err != nil {
		t.Fatal(err)
	}
	for length, ok := range map[int]bool{999: true, 1000: false, 3000: false} {
		keyboard, terminal := openPTY(t)
		done := make(chan error, 1)
		go func() {
			done <- credentialCmd(context.Background(), []string{"set", "api_token"}, terminal, &out, &errb, getenv)
		}()
		waitHidden(t, terminal)
		if _, err := keyboard.WriteString(strings.Repeat("x", length) + "\n"); err != nil {
			t.Fatal(err)
		}
		err := <-done
		if ok && err != nil || !ok && (err == nil || !strings.Contains(err.Error(), "too long for a terminal")) {
			t.Errorf("%d bytes: %v", length, err)
		}
		if !echoes(t, terminal) {
			t.Errorf("%d bytes: the terminal stays without display", length)
		}
	}
}

// TestCredentialSetInterruptedGivesTheTerminalBack: Ctrl-C at the prompt ends
// the command, stores nothing and switches the display on again.
func TestCredentialSetInterruptedGivesTheTerminalBack(t *testing.T) {
	dir := t.TempDir()
	getenv := credEnv(dir)
	var out, errb bytes.Buffer
	if err := credentialCmd(context.Background(), []string{"init"}, nil, &out, &errb, getenv); err != nil {
		t.Fatal(err)
	}
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT} {
		_, terminal := openPTY(t)
		done := make(chan error, 1)
		go func() {
			done <- credentialCmd(context.Background(), []string{"set", "api_token"}, terminal, &out, &errb, getenv)
		}()
		waitHidden(t, terminal)
		if t.Failed() {
			return // no prompt: the signal would end the test process
		}
		if err := syscall.Kill(os.Getpid(), sig); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "nothing was stored") {
				t.Errorf("%v: %v", sig, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%v did not end the command", sig)
		}
		if !echoes(t, terminal) {
			t.Errorf("%v: the terminal stays without display", sig)
		}
	}
	if _, err := os.Stat(getenv("MEISCOPE_CREDENTIAL_FILE")); err == nil {
		t.Error("something was stored")
	}
}

// typeAtEnrol runs enrol --token-file - at a real terminal, calls act once
// the display is off, and returns what the terminal and the command showed.
func typeAtEnrol(t *testing.T, getenv func(string) string, act func(keyboard *os.File)) (shown, printed string, err error) {
	t.Helper()
	keyboard, terminal := openPTY(t)
	var out, errb bytes.Buffer
	deps := defaultEnrolDeps()
	deps.stdin = terminal
	deps.platform = func() enrol.Platform { return enroltest.Platform }
	done := make(chan error, 1)
	go func() {
		done <- enrolCmd(context.Background(), []string{"--token-file", "-"}, &out, &errb, getenv, deps)
	}()
	waitHidden(t, terminal)
	act(keyboard)
	select {
	case err = <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("enrol did not end")
	}
	if !echoes(t, terminal) {
		t.Error("the terminal stays without display")
	}
	return screen(t, keyboard, terminal), out.String() + errb.String(), err
}

// TestEnrolDoesNotShowTheTypedCode types the one-time code at a real terminal.
func TestEnrolDoesNotShowTheTypedCode(t *testing.T) {
	const code = "mse1_synthetic_typed_code" //nolint:gosec // a fake code for the fake core
	core, dir := enroltest.NewCore(t), t.TempDir()
	shown, printed, err := typeAtEnrol(t, enrolEnv(core, dir), func(keyboard *os.File) {
		if _, err := keyboard.WriteString(code + "\n"); err != nil {
			t.Error(err)
		}
	})
	if err != nil {
		t.Fatalf("enrol: %v", err)
	}
	if strings.Contains(shown, "synthetic") || strings.Contains(printed, "synthetic") {
		t.Errorf("the code is shown: terminal %q, output %q", shown, printed)
	}
	if !strings.Contains(printed, "enrolment code (not shown): ") {
		t.Errorf("no prompt: %q", printed)
	}
	if ok, err := identity.Exists(filepath.Join(dir, "state")); err != nil || !ok {
		t.Errorf("not enrolled: %v", err)
	}
}

// TestEnrolRefusesACodeATerminalMayCut: nothing is sent to the core.
func TestEnrolRefusesACodeATerminalMayCut(t *testing.T) {
	core, dir := enroltest.NewCore(t), t.TempDir()
	_, _, err := typeAtEnrol(t, enrolEnv(core, dir), func(keyboard *os.File) {
		if _, err := keyboard.WriteString(strings.Repeat("x", 1000) + "\n"); err != nil {
			t.Error(err)
		}
	})
	if err == nil || !strings.Contains(err.Error(), "too long for a terminal") || !strings.Contains(err.Error(), "the enrolment code was not used") {
		t.Errorf("long line: %v", err)
	}
}

// TestEnrolInterruptedGivesTheTerminalBack: Ctrl-C at the prompt ends enrol.
func TestEnrolInterruptedGivesTheTerminalBack(t *testing.T) {
	core, dir := enroltest.NewCore(t), t.TempDir()
	_, _, err := typeAtEnrol(t, enrolEnv(core, dir), func(*os.File) {
		if t.Failed() {
			t.FailNow() // no prompt: the signal would end the test process
		}
		if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
			t.Error(err)
		}
	})
	if err == nil || !strings.Contains(err.Error(), "interrupted") || !strings.Contains(err.Error(), "the enrolment code was not used") {
		t.Errorf("interrupted: %v", err)
	}
	if ok, err := identity.Exists(filepath.Join(dir, "state")); err != nil || ok {
		t.Errorf("an identity exists: %v, %v", ok, err)
	}
}

const envRole = "TEST_TERMINAL_ROLE"

// typedCommand is "credential set api_token" at a terminal of its own, started
// as a shell starts it: another process owns the terminal, sees the command
// stop, and lets it go on.
type typedCommand struct {
	keyboard, terminal *os.File
	getenv             func(string) string
	events             *bufio.Reader // from the shell: "started PID", "stopped", "ended CODE"
	goOn               *os.File
	pid                int
}

// TestTerminalRoles is the shell and the command of typedCommand.
func TestTerminalRoles(t *testing.T) {
	switch os.Getenv(envRole) {
	case "command":
		if err := credentialCmd(context.Background(), []string{"set", "api_token"}, os.Stdin, os.Stdout, os.Stderr, os.Getenv); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	case "shell":
		events, goOn := os.NewFile(3, "events"), os.NewFile(4, "go on")
		cmd := exec.Command(os.Args[0], "-test.run=^TestTerminalRoles$") //nolint:gosec // the test binary itself
		cmd.Env = append(os.Environ(), envRole+"=command")
		cmd.Stdin, cmd.SysProcAttr = os.Stdin, &syscall.SysProcAttr{Foreground: true, Ctty: 0}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		_, _ = fmt.Fprintln(events, "started", cmd.Process.Pid)
		for {
			var ws syscall.WaitStatus
			if _, err := syscall.Wait4(cmd.Process.Pid, &ws, syscall.WUNTRACED, nil); errors.Is(err, syscall.EINTR) {
				continue
			} else if err != nil {
				t.Fatal(err)
			}
			if !ws.Stopped() {
				_, _ = fmt.Fprintln(events, "ended", ws.ExitStatus()) // -1 after a signal
				return
			}
			_, _ = fmt.Fprintln(events, "stopped")
			_, _ = goOn.Read(make([]byte, 1))
			_ = syscall.Kill(cmd.Process.Pid, syscall.SIGCONT)
		}
	}
}

func startTyped(t *testing.T, prepare func(terminal *os.File)) *typedCommand {
	t.Helper()
	dir := t.TempDir()
	c := &typedCommand{getenv: credEnv(dir)}
	if err := credentialCmd(context.Background(), []string{"init"}, nil, io.Discard, io.Discard, c.getenv); err != nil {
		t.Fatal(err)
	}
	c.keyboard, c.terminal = openPTY(t)
	if prepare != nil {
		prepare(c.terminal)
	}
	events, eventsW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	goOnR, goOn, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = events.Close(), goOn.Close() })
	shell := exec.Command(os.Args[0], "-test.run=^TestTerminalRoles$") //nolint:gosec // the test binary itself
	shell.Env = append(os.Environ(), envRole+"=shell")
	for _, k := range []string{envCredentialFile, envCredentialKey} {
		shell.Env = append(shell.Env, k+"="+c.getenv(k))
	}
	shell.Stdin, shell.ExtraFiles = c.terminal, []*os.File{eventsW, goOnR}
	shell.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := errors.Join(shell.Start(), eventsW.Close(), goOnR.Close()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if c.pid != 0 {
			_ = syscall.Kill(c.pid, syscall.SIGKILL)
		}
		_ = shell.Process.Kill()
		_ = shell.Wait()
	})
	if err := events.SetReadDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	c.events, c.goOn = bufio.NewReader(events), goOn
	if _, err := fmt.Sscanf(c.event(t), "started %d", &c.pid); err != nil {
		t.Fatal(err)
	}
	waitHidden(t, c.terminal)
	return c
}

func (c *typedCommand) event(t *testing.T) string {
	t.Helper()
	line, err := c.events.ReadString('\n')
	if err != nil {
		t.Fatalf("the command neither stops nor ends: %v", err)
	}
	return strings.TrimSpace(line)
}

func (c *typedCommand) typed(t *testing.T, s string) {
	t.Helper()
	if _, err := c.keyboard.WriteString(s); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // the terminal hands it on in its own time
}

// nothingLeft fails when the next program at the terminal, usually the shell,
// would get something of what was typed for this one.
func (c *typedCommand) nothingLeft(t *testing.T) {
	t.Helper()
	if !echoes(t, c.terminal) {
		t.Error("the terminal stays without display")
	}
	c.typed(t, "\n")
	b := make([]byte, 256)
	n, err := c.terminal.Read(b)
	if err != nil || string(b[:n]) != "\n" {
		t.Errorf("left for the next program: %q, %v", b[:n], err)
	}
}

func (c *typedCommand) stored(t *testing.T) string {
	t.Helper()
	src, _, _ := fileSource(c.getenv)
	s, err := src.Get(context.Background(), "api_token")
	if errors.Is(err, credential.ErrNoFile) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return s.Reveal()
}

// TestPastedLinesDoNotReachTheShell: the first line is the value, the others
// are dropped.
func TestPastedLinesDoNotReachTheShell(t *testing.T) {
	c := startTyped(t, nil)
	c.typed(t, "synthetic-one\nsynthetic-two\nsynthetic-three")
	if got := c.event(t); got != "ended 0" {
		t.Fatal(got)
	}
	c.nothingLeft(t)
	if got := c.stored(t); got != "synthetic-one" {
		t.Errorf("stored %q", got)
	}
}

// TestAnEndFromOutsideLeavesNothingTyped: half a value is typed when the
// command is ended.
func TestAnEndFromOutsideLeavesNothingTyped(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT} {
		t.Run(sig.String(), func(t *testing.T) {
			c := startTyped(t, nil)
			c.typed(t, "synthetic-ha")
			if err := syscall.Kill(c.pid, sig); err != nil {
				t.Fatal(err)
			}
			if got := c.event(t); got != "ended 1" {
				t.Errorf("%s, want the command's own end", got)
			}
			c.nothingLeft(t)
			if got := c.stored(t); got != "" {
				t.Errorf("stored %q", got)
			}
		})
	}
}

// TestKeysThatEndTheCommand: Ctrl-C and Ctrl-\ work at the prompt, also at a
// terminal on which they were switched off before.
func TestKeysThatEndTheCommand(t *testing.T) {
	for name, key := range map[string]string{"Ctrl-C": "\x03", "Ctrl-\\": "\x1c"} {
		t.Run(name, func(t *testing.T) {
			c := startTyped(t, func(terminal *os.File) {
				st, err := termios(terminal)
				if err != nil {
					t.Fatal(err)
				}
				st.Lflag &^= syscall.ISIG
				if err := setTermios(terminal, st); err != nil {
					t.Fatal(err)
				}
			})
			c.typed(t, "synthetic-ha"+key)
			if got := c.event(t); got != "ended 1" {
				t.Errorf("%s, want the command's own end", got)
			}
			c.nothingLeft(t)
		})
	}
}

// TestCtrlZGivesTheTerminalBack: while the command is stopped the terminal
// shows what is typed; when it goes on it asks again, without display.
func TestCtrlZGivesTheTerminalBack(t *testing.T) {
	c := startTyped(t, nil)
	for range 2 {
		c.typed(t, "synthetic-ha\x1a")
		if got := c.event(t); got != "stopped" {
			t.Fatal(got)
		}
		c.nothingLeft(t)
		if _, err := c.goOn.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		waitHidden(t, c.terminal)
	}
	c.typed(t, "synthetic-value\n")
	if got := c.event(t); got != "ended 0" {
		t.Fatal(got)
	}
	c.nothingLeft(t)
	if got := c.stored(t); got != "synthetic-value" {
		t.Errorf("stored %q", got)
	}
}

// TestReadyBeforeHidden: Ctrl-Z is taken before the display is switched off.
// Otherwise it could stop the command with the display off. A command that
// reads a pipe does not take it.
func TestReadyBeforeHidden(t *testing.T) {
	_, terminal := openPTY(t)
	called := 0
	restore, err := hideInput(terminal, func() {
		called++
		if !echoes(t, terminal) {
			t.Error("the display is already off")
		}
	})
	if err != nil || called != 1 || echoes(t, terminal) {
		t.Fatalf("called %d times, %v", called, err)
	}
	restore()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = r.Close(), w.Close() }()
	if restore, err := hideInput(r, func() { called++ }); restore != nil || err != nil || called != 1 {
		t.Errorf("a pipe: called %d times, %v", called, err)
	}
}

type panicWriter struct{}

func (panicWriter) Write([]byte) (int, error) { panic("synthetic") }

// TestAPanicGivesTheTerminalBack: the prompt cannot be written.
func TestAPanicGivesTheTerminalBack(t *testing.T) {
	_, terminal := openPTY(t)
	func() {
		defer func() {
			if recover() == nil {
				t.Error("no panic")
			}
		}()
		_, _ = readValue(terminal, panicWriter{}, "value")
	}()
	if !echoes(t, terminal) {
		t.Error("the terminal stays without display")
	}
}

// TestTheKeyIsNotShownOnATerminal: neither with --out - nor with the terminal as the
// file.
func TestTheKeyIsNotShownOnATerminal(t *testing.T) {
	p := newTwoPlaces(t)
	setUpMode(t, p.dir)
	keyboard, terminal := openPTY(t)
	if _, err := exportToFile(t, p.settings(false, ""), terminal); err == nil || !strings.Contains(err.Error(), "the hostname key is not shown on a terminal") {
		t.Errorf("%v", err)
	}
	for _, path := range []string{terminal.Name(), "/dev/tty", "/dev/stdout"} {
		if _, err := exportTo(t, p.settings(false, ""), path); err == nil {
			t.Errorf("%s is taken as a file", path)
		}
	}
	if shown := screen(t, keyboard, terminal); strings.Contains(shown, privacy.KeyPrefix) || shown != "marker" {
		t.Errorf("the terminal shows %d characters", len(shown))
	}
}
