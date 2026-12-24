package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/identity"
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
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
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
