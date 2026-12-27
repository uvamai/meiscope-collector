package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/vault"
)

// showRef is a name from the credential file as a command prints it. The
// service's user can write the file, and root reads the output at a terminal:
// nothing in a name may control it.
func showRef(r string) string {
	if credential.ValidRef(r) {
		return r
	}
	return strconv.QuoteToASCII(platform.Clip(r, 100)) + " (not a credential name)"
}

// showRefs is a list of such names.
func showRefs(refs []string) string {
	shown := make([]string, len(refs))
	for i, r := range refs {
		shown[i] = showRef(r)
	}
	return strings.Join(shown, ", ")
}

// Credential file settings: MEISCOPE_CREDENTIAL_FILE is the age-encrypted
// credential file, MEISCOPE_CREDENTIAL_KEY_FILE the collector's age identity
// file (its keystore).
const (
	envCredentialFile = "MEISCOPE_CREDENTIAL_FILE"     //nolint:gosec // an environment variable name
	envCredentialKey  = "MEISCOPE_CREDENTIAL_KEY_FILE" //nolint:gosec // an environment variable name
)

// credentialSource builds the credential source a command reads from, or says
// what is wrong with its settings. A command calls it once and hands the
// source to all its parts.
type credentialSource func(getenv func(string) string) (credential.Source, error)

// fileSource returns the configured encrypted-file source, or false when
// neither variable is set. One without the other is an error.
func fileSource(getenv func(string) string) (credential.FileSource, bool, error) {
	f, k := getenv(envCredentialFile), getenv(envCredentialKey)
	switch {
	case f == "" && k == "":
		return credential.FileSource{}, false, nil
	case f == "" || k == "":
		return credential.FileSource{}, false, fmt.Errorf("set both %s and %s, or neither", envCredentialFile, envCredentialKey)
	}
	return credential.FileSource{Path: f, IdentityPath: k}, true, nil
}

// httpDebugGuard refuses to run with Go's HTTP/2 debug log switched on: it
// writes request headers and bodies, and so tokens and passwords, to standard
// error. Go reads the setting before main starts, so it cannot be switched
// off here.
func httpDebugGuard(getenv func(string) string) error {
	if strings.Contains(getenv("GODEBUG"), "http2debug") {
		return errors.New("GODEBUG contains http2debug, which writes request headers with credentials to the log: remove it")
	}
	return nil
}

// maxTyped is the length from which a line typed at a terminal is refused. A
// terminal drops what exceeds its line limit without an error (1024 bytes on
// macOS, 4096 on Linux), and a value cut that way must not be stored.
const maxTyped = 1000

// readValue reads one line from standard input, without the line end. On a
// terminal it asks for what is wanted, and what is typed is not shown.
func readValue(stdin io.Reader, stderr io.Writer, what string) (string, error) {
	f, ok := stdin.(*os.File)
	if !ok {
		return readLine(stdin)
	}
	// Main turns the first two into a cancelled context, which does not end a
	// read, and the others end the process at once. All are taken here, before
	// the display is switched off, so that it is always switched on again. No
	// program can do that when it is killed (SIGKILL) or aborted (SIGABRT).
	end := []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, end...)
	defer signal.Stop(sig)
	// Ctrl-Z as well, but only at a terminal: Go cannot give it back its
	// default action, and a command that reads a pipe keeps that.
	stop := make(chan os.Signal, 1)
	defer signal.Stop(stop)
	restore, err := hideInput(f, func() { signal.Notify(stop, stopSignal) })
	if err != nil {
		return "", errShown(err)
	}
	if restore == nil { // not a terminal
		signal.Stop(sig)
		return readLine(f)
	}
	defer fmt.Fprintln(stderr)
	defer func() { restore() }()
	fmt.Fprintf(stderr, "%s (not shown): ", what)
	type answer struct {
		line string
		err  error
	}
	got := make(chan answer, 1)
	go func() {
		line, err := readLine(f)
		got <- answer{line, err}
	}()
	for {
		select {
		case a := <-got:
			if len(a.line) >= maxTyped {
				return "", errors.New("the value is too long for a terminal, which cuts long lines: pipe it in instead")
			}
			return a.line, a.err
		case <-sig:
			return "", errors.New("interrupted")
		case <-stop:
			restore()
			suspend()
			hidden, err := hideInput(f, func() {})
			if err != nil {
				return "", errShown(err)
			}
			if hidden != nil {
				restore = hidden
			}
			fmt.Fprintf(stderr, "\n%s (not shown): ", what)
		}
	}
}

func errShown(err error) error {
	return fmt.Errorf("the value typed here would be shown on the screen (%w): pipe it in instead", err)
}

func readLine(r io.Reader) (string, error) {
	line, err := bufio.NewReader(io.LimitReader(r, 1<<20)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// credentialCmd manages the credential file: init creates the identity,
// set stores one value read from standard input (never from an argument,
// which would land in shell history), delete removes one, list prints the
// references only, and vault names the credentials that come from a vault.
func credentialCmd(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("credential", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if len(args) == 0 {
		return errors.New("usage: credential init | set REF (value on stdin) | delete REF | list")
	}
	sub, rest := args[0], args[1:]
	if sub != "vault" { // it has flags of its own
		if err := fs.Parse(rest); err != nil {
			return err
		}
	}
	src, ok, err := fileSource(getenv)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("set both %s and %s", envCredentialFile, envCredentialKey)
	}
	switch sub {
	case "init":
		if err := credential.InitIdentity(src.IdentityPath); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "created the identity file %s (mode 0600); back it up separately from the credential file\n", src.IdentityPath)
		return nil
	case "set":
		if fs.NArg() != 1 {
			return errors.New("usage: credential set REF (the value is read from standard input)")
		}
		if err := notFromVault(getenv, fs.Arg(0)); err != nil { // before the value is typed
			return err
		}
		value, err := readValue(stdin, stderr, "value for "+fs.Arg(0))
		if err != nil {
			return fmt.Errorf("%w; nothing was stored", err)
		}
		err = src.WithLock(ctx, true, func(l *credential.Locked) error {
			if err := notFromVault(getenv, fs.Arg(0)); err != nil {
				return err
			}
			return l.Set(fs.Arg(0), value)
		})
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "stored credential %s\n", fs.Arg(0))
		return nil
	case "delete":
		if fs.NArg() != 1 {
			return errors.New("usage: credential delete REF")
		}
		err := src.WithLock(ctx, false, func(l *credential.Locked) error {
			c, err := l.Contents()
			if err != nil {
				return err
			}
			v, _ := c.Get(fs.Arg(0))
			if err := notTheBufferKey(getenv, fs.Arg(0), v); err != nil {
				return err
			}
			return l.Delete(fs.Arg(0))
		})
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "deleted credential %s\n", fs.Arg(0))
		return nil
	case "vault":
		return vaultCmd(ctx, rest, stdout, stderr, getenv, src)
	case "list":
		refs, err := src.Refs()
		if err != nil {
			return err
		}
		for _, r := range refs {
			fmt.Fprintln(stdout, showRef(r))
		}
		return nil
	default:
		return fmt.Errorf("unknown credential subcommand %q", sub)
	}
}

// notFromVault refuses a name that the installed vault setup lists.
func notFromVault(getenv func(string) string, ref string) error {
	conf, err := vault.Load(stateDir(getenv), vaultEnv(getenv))
	if err != nil {
		return nil //nolint:nilerr // no setup, or one that cannot be used: then the mark in the credential file counts
	}
	if _, listed := conf.Credentials[ref]; listed {
		return fmt.Errorf("credential %s comes from the vault: change it there, or take it out of the vault setup first", ref)
	}
	return nil
}
