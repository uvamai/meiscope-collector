package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/uvamai/meiscope-collector/internal/advice"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/egress"
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/vault"
	"github.com/uvamai/meiscope-collector/internal/winsec"
)

const envBufferKeyRef = "MEISCOPE_BUFFER_KEY_REF"

// newVaultReader builds the reader for a vault setup; tests replace it: a
// HashiCorp Vault or OpenBao, or an Azure Key Vault.
var newVaultReader = func(conf *vault.Config, getenv func(string) string, own vault.OwnFunc, src credential.Source) (vault.Reader, error) {
	o := vault.Options{StateDir: stateDir(getenv), Service: vaultService.Load(), Own: own, Note: vaultNote, NoPause: vaultNoPause.Load()}
	if conf.Connection().Proxy == vault.ProxyCollector {
		cfg := egress.LoadConfig(getenv)
		cfg.CABundle = "" // the vault's CA comes from the setup only
		t, err := egress.Transport(cfg, src, egress.Options{})
		if err != nil {
			return nil, fmt.Errorf("the collector's proxy settings: %w", err)
		}
		o.ProxyBase = t
	}
	var r interface {
		vault.Reader
		Close()
		Status() (map[string]vault.NameStatus, bool)
	}
	var err error
	if conf.Azure != nil {
		r, err = vault.NewAzure(conf, o)
	} else {
		r, err = vault.NewHashiCorp(conf, o)
	}
	if err != nil {
		return nil, err
	}
	openReaders.add(r)
	openReaders.track(conf.Address(), conf.Names(), r)
	return r, nil
}

// vaultService is set while this process is the collector's service: it counts
// sign-ins in memory when the count file cannot be used.
var vaultService atomic.Bool

// vaultNote writes what the reader has to say to the log.
var vaultNote = func(s string) { slog.Warn("vault", "detail", s) }

// openReaders are the readers of this process; their tokens are revoked at its
// end.
var openReaders readers

type readers struct {
	mu      sync.Mutex
	list    []interface{ Close() }
	tracked []trackedReader
}

// trackedReader is a reader whose names /status shows.
type trackedReader struct {
	address string
	names   []string
	r       interface {
		Status() (map[string]vault.NameStatus, bool)
	}
}

func (r *readers) track(address string, names []string, s interface {
	Status() (map[string]vault.NameStatus, bool)
},
) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tracked = append(r.tracked, trackedReader{address: address, names: names, r: s})
}

// credentialStatus is the part of GET /status about credentials from a vault:
// per name its source, last success and the class of the last error; never a
// value, path or the vault's text.
type credentialStatus struct {
	Vault string `json:"vault"`
	// SignInCount is file, or memory when the count file cannot be used.
	SignInCount string                     `json:"signin_count"`
	Names       map[string]credentialState `json:"names"`
}

type credentialState struct {
	Source      string    `json:"source"`
	LastSuccess time.Time `json:"last_success,omitzero"`
	LastError   time.Time `json:"last_error,omitzero"`
	ErrorClass  string    `json:"error_class,omitempty"`
}

// status merges what every reader of this process saw; nil without a vault.
func (r *readers) status() *credentialStatus {
	r.mu.Lock()
	tracked := slices.Clone(r.tracked)
	r.mu.Unlock()
	if len(tracked) == 0 {
		return nil
	}
	out := &credentialStatus{SignInCount: "file", Names: map[string]credentialState{}}
	for _, t := range tracked {
		out.Vault = vaultOrigin(t.address)
		st, memory := t.r.Status()
		if memory {
			out.SignInCount = "memory"
		}
		for _, n := range t.names {
			cur := out.Names[n]
			cur.Source = "vault"
			s := st[n]
			if s.LastSuccess.After(cur.LastSuccess) {
				cur.LastSuccess = s.LastSuccess
			}
			if s.LastError.After(cur.LastError) {
				cur.LastError, cur.ErrorClass = s.LastError, s.ErrorClass
			}
			out.Names[n] = cur
		}
	}
	for n, c := range out.Names {
		if c.LastSuccess.After(c.LastError) {
			c.ErrorClass = "" // it works again
			out.Names[n] = c
		}
	}
	return out
}

// vaultOrigin is the scheme and host of a vault's address.
func vaultOrigin(address string) string {
	if u, err := url.Parse(address); err == nil && u.Host != "" {
		return u.Scheme + "://" + u.Host
	}
	return ""
}

func (r *readers) add(c interface{ Close() }) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.list = append(r.list, c)
}

// closeAll revokes the tokens, each in at most two seconds.
func (r *readers) closeAll() {
	r.mu.Lock()
	list := r.list
	r.list = nil
	r.mu.Unlock()
	for _, c := range list {
		c.Close()
	}
}

// vaultEnv is what a vault setup must fit on this host.
func vaultEnv(getenv func(string) string) vault.Env {
	e := egress.LoadConfig(getenv)
	env := vault.Env{ProxyURL: e.ProxyURL, ProxyRef: e.CredentialRef, OwnRefs: []string{bufferKeyRef(getenv)}}
	if env.ProxyURL == "" {
		for _, k := range []string{"HTTPS_PROXY", "https_proxy"} {
			if env.ProxyURL == "" {
				env.ProxyURL = strings.TrimSpace(getenv(k))
			}
		}
	}
	return env
}

// withVault puts the vault setup of this host, if there is one, in front of
// the local source. file is nil when no credential file is set up.
func withVault(getenv func(string) string, file *credential.FileSource, other credential.Source) credential.Source {
	var src *vault.Source
	src = vault.OpenWith(stateDir(getenv), vaultEnv(getenv), file, other, func(c *vault.Config, own vault.OwnFunc) (vault.Reader, error) {
		return newVaultReader(c, getenv, own, laterSource{&src})
	})
	return src
}

// laterSource is a source that exists only after the reader is built: the
// proxy login is read when a connection is made.
type laterSource struct{ p **vault.Source }

func (l laterSource) Get(ctx context.Context, ref string) (credential.Secret, error) {
	return (*l.p).Get(ctx, ref)
}

func (l laterSource) For(user string) credential.Source { return (*l.p).For(user) }

const vaultUsage = "usage: credential vault use FILE [--remove-file-values] | off [--yes]"

// vaultCmd installs or removes the vault setup.
func vaultCmd(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, file credential.FileSource) error {
	if len(args) == 0 {
		return errors.New(vaultUsage)
	}
	sub, rest := args[0], args[1:]
	flags := flag.NewFlagSet("credential vault "+sub, flag.ContinueOnError)
	flags.SetOutput(stderr)
	remove, yes := new(bool), new(bool)
	switch sub {
	case "use":
		remove = flags.Bool("remove-file-values", false, "remove the values of the listed credentials from the credential file")
	case "off":
		yes = flags.Bool("yes", false, "do it")
	default:
		return errors.New(vaultUsage)
	}
	// The flag may stand before or after FILE.
	if err := flags.Parse(rest); err != nil {
		return err
	}
	names := flags.Args()
	if len(names) > 1 {
		if err := flags.Parse(names[1:]); err != nil {
			return err
		}
		names = append(names[:1:1], flags.Args()...)
	}
	switch {
	case sub == "use" && len(names) == 1:
		return vaultUse(ctx, names[0], *remove, stdout, getenv, file)
	case sub == "off" && len(names) == 0:
		return vaultOff(ctx, *yes, stdout, getenv, file)
	}
	return errors.New(vaultUsage)
}

// vaultUse installs the setup in path. Nothing is written or removed before
// every listed credential has been read from the vault.
func vaultUse(ctx context.Context, path string, remove bool, stdout io.Writer, getenv func(string) string, file credential.FileSource) error {
	env := vaultEnv(getenv)
	conf, err := vault.ReadFile(path, env)
	if err != nil {
		return err // it names the file
	}
	installed, err := conf.Install(filepath.Dir(path), env)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	own := vault.OwnFunc(file.Get)
	reader, err := newVaultReader(conf, getenv, own, file)
	if err != nil {
		return err
	}
	failed := 0
	for _, name := range conf.Names() {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		v, err := reader.Read(ctx, name, conf.Credentials[name])
		cancel()
		if err == nil && v.Empty() {
			err = errors.New("the value is empty")
		}
		if err != nil {
			failed++
			fmt.Fprintf(stdout, "%s: FAILED: %v\n", name, err)
			continue
		}
		fmt.Fprintf(stdout, "%s: works\n", name)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d credentials cannot be read from the vault; nothing was changed", failed, len(conf.Credentials))
	}
	return file.WithLock(ctx, true, func(l *credential.Locked) error {
		contents, err := fileContents(l)
		if err != nil {
			return err
		}
		var inFile []string
		for _, name := range conf.Names() {
			v, ok := contents.Get(name)
			if !ok {
				continue
			}
			if err := notTheBufferKey(getenv, name, v); err != nil {
				return err
			}
			inFile = append(inFile, name)
		}
		if len(inFile) > 0 && !remove {
			return fmt.Errorf("the credential file still has a value for %s; nothing was changed. Run the command again with --remove-file-values to remove it there", strings.Join(inFile, ", "))
		}
		state, err := statedir.Create(stateDir(getenv))
		if err != nil {
			return fmt.Errorf("state directory: %w", err)
		}
		defer func() { _ = state.Close() }()
		old := whoMadeText(state)
		if err := vault.Apply(state.ForSetup(), l, installed, conf.Names()); err != nil {
			return err
		}
		if old != "" {
			fmt.Fprintln(stdout, old+"replaced")
		}
		fmt.Fprintf(stdout, "these credentials now come from the vault only: %s\n", strings.Join(conf.Names(), ", "))
		var left []string
		for _, n := range contents.VaultNames {
			if _, listed := conf.Credentials[n]; !listed {
				left = append(left, n)
			}
		}
		if len(left) > 0 {
			fmt.Fprintf(stdout, "these credentials are no longer in the vault setup and have no value now: %s\n", showRefs(left))
		}
		fmt.Fprintf(stdout, "restart the collector: %s\n", advice.Restart(runtime.GOOS))
		if len(inFile) > 0 {
			fmt.Fprintln(stdout, "delete old backups of the credential file: they still hold the values that were removed")
		}
		return nil
	})
}

// whoMade is replaced by a test.
var whoMade = (*statedir.Dir).WhoMade

// whoMadeText is the begin of a line about the setup in state when it is not one
// that only administrators can have written, and else empty.
func whoMadeText(state *statedir.Dir) string {
	maker, err := whoMade(state, vault.FileName)
	switch {
	case err != nil:
		return "nobody could check who made the set-up that was there; it was "
	case maker == winsec.SomebodyElse:
		return "the set-up that was there was not made by an administrator; it was "
	case maker == winsec.Changeable:
		return "others than administrators could change the set-up that was there; it was "
	}
	return ""
}

// fileContents reads the credential file for a command that can also work
// without one, and repairs a damaged mark.
func fileContents(l *credential.Locked) (credential.Contents, error) {
	c, err := l.Contents()
	if errors.Is(err, credential.ErrNoFile) || errors.Is(err, credential.ErrVaultNames) {
		err = nil
	}
	return c, err
}

// vaultOff removes the setup. It also works when the setup is damaged or
// only the mark in the credential file is left.
func vaultOff(ctx context.Context, yes bool, stdout io.Writer, getenv func(string) string, file credential.FileSource) error {
	// With no setup and no credential file there is nothing to remove, and the
	// command makes no directory and no lock to say so.
	if _, err := vault.Load(stateDir(getenv), vaultEnv(getenv)); errors.Is(err, fs.ErrNotExist) {
		if _, err := os.Lstat(file.Path); errors.Is(err, fs.ErrNotExist) {
			return errors.New("no vault is set up")
		}
	}
	return file.WithLock(ctx, true, func(l *credential.Locked) error {
		conf, confErr := vault.Load(stateDir(getenv), vaultEnv(getenv))
		if errors.Is(confErr, fs.ErrPermission) {
			return fmt.Errorf("%w; nothing was changed. Run the command %s", confErr, advice.Elevate(runtime.GOOS))
		}
		contents, err := fileContents(l)
		if err != nil {
			return err
		}
		installed, marked := !errors.Is(confErr, fs.ErrNotExist), contents.VaultNames != nil
		if !installed && !marked {
			return errors.New("no vault is set up")
		}
		without, again := namesAfterOff(conf, installed && !marked, contents)
		if len(without) > 0 {
			fmt.Fprintf(stdout, "without the vault these credentials have no value: %s\n", showRefs(without))
		}
		if len(again) > 0 {
			fmt.Fprintf(stdout, "without the vault the value in the credential file is used again, which may be an old one, for: %s\n", showRefs(again))
		}
		if !yes {
			return errors.New("nothing was changed; run the command again with --yes to stop using the vault")
		}
		state, err := statedir.Create(stateDir(getenv))
		if err != nil {
			return fmt.Errorf("state directory: %w", err)
		}
		defer func() { _ = state.Close() }()
		old := ""
		if installed {
			old = whoMadeText(state)
		}
		if err := vault.Remove(state.ForSetup(), l, installed, marked); err != nil {
			return err
		}
		if old != "" {
			fmt.Fprintln(stdout, old+"removed")
		}
		fmt.Fprintf(stdout, "the vault is no longer used; restart the collector: %s\n", advice.Restart(runtime.GOOS))
		return nil
	})
}

// namesAfterOff says what the end of the vault means for each name: it has no
// value, or the one in the file counts again. conf is nil when the setup cannot
// be used; if there is no mark either (unfinished), no name of the file is used
// now, so every one counts again.
func namesAfterOff(conf *vault.Config, unfinished bool, c credential.Contents) (without, again []string) {
	names := slices.Clone(c.VaultNames)
	if conf != nil {
		names = append(names, conf.Names()...)
	} else if unfinished {
		names = append(names, c.Refs()...)
	}
	slices.Sort(names)
	for _, n := range slices.Compact(names) {
		if _, ok := c.Get(n); !ok {
			without = append(without, n)
		} else if !credential.Reserved(n) {
			again = append(again, n)
		}
	}
	return without, again
}
