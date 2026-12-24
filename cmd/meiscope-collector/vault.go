package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/egress"
	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/vault"
)

const envBufferKeyRef = "MEISCOPE_BUFFER_KEY_REF"

// newVaultReader builds the reader for a vault setup; tests replace it. This
// version has none, so no setup can be installed with it.
var newVaultReader = func(*vault.Config) (vault.Reader, error) { return nil, vault.ErrNoReader }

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
	return vault.Open(stateDir(getenv), vaultEnv(getenv), file, other, nil)
}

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
		return vaultOff(*yes, stdout, getenv, file)
	}
	return errors.New(vaultUsage)
}

// vaultUse installs the setup in path. Nothing is written or removed before
// every listed credential has been read from the vault.
func vaultUse(ctx context.Context, path string, remove bool, stdout io.Writer, getenv func(string) string, file credential.FileSource) error {
	env := vaultEnv(getenv)
	conf, err := vault.ReadFile(path, env)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	installed, err := conf.Install(filepath.Dir(path), env)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	reader, err := newVaultReader(conf)
	if err != nil {
		return err
	}
	contents, err := file.Contents()
	if err != nil && !errors.Is(err, credential.ErrNoFile) && !errors.Is(err, credential.ErrVaultNames) {
		return err
	}
	failed := 0
	var inFile []string
	for _, name := range conf.Names() {
		if _, ok := contents.Get(name); ok {
			inFile = append(inFile, name)
		}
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
	if len(inFile) > 0 && !remove {
		return fmt.Errorf("the credential file still has a value for %s; nothing was changed. Run the command again with --remove-file-values to remove it there", strings.Join(inFile, ", "))
	}
	// The setup comes first. If the command ends between the two steps, the
	// names are in both places or not marked yet, and the same command
	// finishes the work; no value is lost before the setup is there.
	dir := stateDir(getenv)
	if err := fsutil.MkdirAll(fsutil.OS{}, dir, 0o700); err != nil {
		return fmt.Errorf("state directory: %w", err)
	}
	if err := fsutil.WriteFileAtomic(filepath.Join(dir, vault.FileName), installed); err != nil {
		return err
	}
	if err := file.SetVaultNames(conf.Names()); err != nil {
		return fmt.Errorf("the vault setup is written, but the credential file is not changed yet; run the command again: %w", err)
	}
	fmt.Fprintf(stdout, "these credentials now come from the vault only: %s\n", strings.Join(conf.Names(), ", "))
	var left []string
	for _, n := range contents.VaultNames {
		if _, listed := conf.Credentials[n]; !listed {
			left = append(left, n)
		}
	}
	if len(left) > 0 {
		fmt.Fprintf(stdout, "these credentials are no longer in the vault setup and have no value now: %s\n", strings.Join(left, ", "))
	}
	fmt.Fprintln(stdout, "restart the collector: systemctl restart meiscope-collector")
	if len(inFile) > 0 {
		fmt.Fprintln(stdout, "delete old backups of the credential file: they still hold the values that were removed")
	}
	return nil
}

// vaultOff removes the setup. It also works when the setup is damaged or
// only the mark in the credential file is left.
func vaultOff(yes bool, stdout io.Writer, getenv func(string) string, file credential.FileSource) error {
	dir := stateDir(getenv)
	conf, confErr := vault.Load(dir, vaultEnv(getenv))
	contents, err := file.Contents()
	if err != nil && !errors.Is(err, credential.ErrNoFile) && !errors.Is(err, credential.ErrVaultNames) {
		return err
	}
	names := slices.Clone(contents.VaultNames)
	if conf != nil {
		names = append(names, conf.Names()...)
	}
	slices.Sort(names)
	names = slices.Compact(names)
	missing := errors.Is(confErr, fs.ErrNotExist)
	if missing && contents.VaultNames == nil {
		return errors.New("no vault is set up")
	}
	var without []string
	for _, n := range names {
		if _, ok := contents.Get(n); !ok {
			without = append(without, n)
		}
	}
	if len(without) > 0 {
		fmt.Fprintf(stdout, "without the vault these credentials have no value: %s\n", strings.Join(without, ", "))
	}
	if !yes {
		return errors.New("nothing was changed; run the command again with --yes to stop using the vault")
	}
	if !missing {
		disk := fsutil.OS{}
		if err := disk.Remove(filepath.Join(dir, vault.FileName)); err != nil {
			return err
		}
		if err := disk.SyncDir(dir); err != nil {
			return err
		}
	}
	if contents.VaultNames != nil {
		if err := file.SetVaultNames(nil); err != nil {
			return err
		}
	}
	fmt.Fprintln(stdout, "the vault is no longer used; restart the collector: systemctl restart meiscope-collector")
	return nil
}
